<?php

declare(strict_types=1);

require __DIR__ . '/../src/autoload.php';

use App\Auth\AuthService;
use App\Auth\RequireRole;
use App\Middleware\JwtAuthMiddleware;
use App\Middleware\RbacMiddleware;
use App\Middleware\Request;
use App\Middleware\Response;
use App\Store\InMemoryRefreshTokenStore;
use App\Token\JwtSigner;
use App\Token\TokenException;
use App\Token\TokenPayload;

#[RequireRole('user', 'admin')]
final class ReportsController
{
    public function index(Request $request): Response
    {
        /** @var TokenPayload $payload */
        $payload = $request->getAttribute(JwtAuthMiddleware::ATTR_AUTH_PAYLOAD);
        return Response::json(200, ['subject' => $payload->getSubject(), 'action' => 'index']);
    }

    #[RequireRole('admin')]
    public function destroy(Request $request): Response
    {
        return Response::json(200, ['deleted' => true]);
    }
}

$passed = 0;
$failed = 0;

function test(string $name, callable $fn): void
{
    global $passed, $failed;
    try {
        $fn();
        $passed++;
        echo "[PASS] {$name}\n";
    } catch (Throwable $e) {
        $failed++;
        echo "[FAIL] {$name}: {$e->getMessage()}\n";
    }
}

function assertSame(mixed $expected, mixed $actual, string $msg = ''): void
{
    if ($expected !== $actual) {
        $prefix = $msg !== '' ? $msg . ': ' : '';
        throw new RuntimeException($prefix . 'expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
    }
}

function assertThrows(string $expectedClass, callable $fn, ?int $expectedCode = null): void
{
    try {
        $fn();
    } catch (Throwable $e) {
        if (!$e instanceof $expectedClass) {
            throw new RuntimeException("Expected {$expectedClass}, got " . $e::class . ": {$e->getMessage()}");
        }
        if ($expectedCode !== null && $e->getCode() !== $expectedCode) {
            throw new RuntimeException("Expected code {$expectedCode}, got {$e->getCode()}");
        }
        return;
    }
    throw new RuntimeException("Expected exception {$expectedClass}, but none was thrown");
}

$secret = 'super-secret-signing-key-2021';
$now = 1610640000;
$clock = static function () use (&$now): int {
    return $now;
};

test('JwtSigner signs and verifies valid HS256 token', function () use ($secret, $clock, &$now): void {
    $signer = new JwtSigner($secret, $clock);
    $payload = new TokenPayload(
        subject: 'user-42',
        roles: ['user', 'editor'],
        issuedAt: $now,
        expiresAt: $now + 900,
        tokenId: 'jti-1',
        customClaims: ['tenant' => 'acme'],
    );

    $jwt = $signer->sign($payload);
    $decoded = $signer->verify($jwt);

    assertSame('user-42', $decoded->getSubject());
    assertSame(['user', 'editor'], $decoded->getRoles());
    assertSame('acme', $decoded->getCustomClaims()['tenant']);
});

test('JwtSigner rejects expired token and honors leeway', function () use ($secret, $clock, &$now): void {
    $strictSigner = new JwtSigner($secret, $clock);
    $leewaySigner = new JwtSigner($secret, $clock, leewaySeconds: 30);

    $payload = new TokenPayload('user-1', ['user'], $now - 600, $now - 10, 'jti-exp');
    $jwt = $strictSigner->sign($payload);

    assertThrows(TokenException::class, fn () => $strictSigner->verify($jwt), TokenException::CODE_EXPIRED);
    $decoded = $leewaySigner->verify($jwt);
    assertSame('user-1', $decoded->getSubject());
});

test('JwtSigner rejects nbf token before valid time', function () use ($secret, $clock, &$now): void {
    $signer = new JwtSigner($secret, $clock);
    $payload = new TokenPayload('user-1', ['user'], $now, $now + 600, 'jti-nbf', notBefore: $now + 60);
    $jwt = $signer->sign($payload);

    assertThrows(TokenException::class, fn () => $signer->verify($jwt), TokenException::CODE_NOT_BEFORE);
});

test('JwtSigner rejects tampered signature, empty segments, and alg none', function () use ($secret, $clock, &$now): void {
    $signer = new JwtSigner($secret, $clock);
    $jwt = $signer->sign(new TokenPayload('user-1', ['user'], $now, $now + 60, 'jti-sig'));
    $tampered = substr($jwt, 0, -2) . 'xx';

    assertThrows(TokenException::class, fn () => $signer->verify($tampered), TokenException::CODE_INVALID_SIGNATURE);
    assertThrows(TokenException::class, fn () => $signer->verify(''), TokenException::CODE_MALFORMED);
    assertThrows(TokenException::class, fn () => $signer->verify('abc..def'), TokenException::CODE_MALFORMED);

    $algNoneHeader = rtrim(strtr(base64_encode('{"alg":"none","typ":"JWT"}'), '+/', '-_'), '=');
    $body = rtrim(strtr(base64_encode('{"sub":"admin","iat":1,"exp":9999999999,"jti":"x"}'), '+/', '-_'), '=');
    assertThrows(TokenException::class, fn () => $signer->verify("{$algNoneHeader}.{$body}.sig"), TokenException::CODE_UNSUPPORTED_ALG);
});

test('AuthService rotates refresh tokens and revokes family on reuse', function () use ($secret, $clock, &$now): void {
    $signer = new JwtSigner($secret, $clock);
    $store = new InMemoryRefreshTokenStore();
    $auth = new AuthService($signer, $store, accessTtlSeconds: 300, refreshTtlSeconds: 3600, clock: $clock);

    $pair1 = $auth->issueTokens('user-7', ['user']);
    $pair2 = $auth->refresh($pair1->getRefreshToken());

    assertSame(true, $pair2->getRefreshToken() !== $pair1->getRefreshToken());

    // Replaying pair1 must fail AND revoke the whole family (including pair2).
    assertThrows(TokenException::class, fn () => $auth->refresh($pair1->getRefreshToken()), TokenException::CODE_REVOKED);
    assertThrows(TokenException::class, fn () => $auth->refresh($pair2->getRefreshToken()), TokenException::CODE_REVOKED);
});

test('JwtAuthMiddleware + RbacMiddleware enforce auth and PHP 8 attributes', function () use ($secret, $clock, &$now): void {
    $signer = new JwtSigner($secret, $clock);
    $store = new InMemoryRefreshTokenStore();
    $auth = new AuthService($signer, $store, clock: $clock);
    $controller = new ReportsController();

    $runPipeline = static function (Request $req, string $method) use ($signer, $controller): Response {
        $jwtMw = new JwtAuthMiddleware($signer);
        $rbacMw = new RbacMiddleware($controller, $method);
        return $jwtMw->process($req, static fn (Request $r): Response => $rbacMw->process(
            $r,
            static fn (Request $authed): Response => $controller->{$method}($authed)
        ));
    };

    // Missing header -> 401
    $res401 = $runPipeline(new Request('GET', '/reports'), 'index');
    assertSame(401, $res401->getStatusCode());

    // Case-insensitive header + user role -> 200 on index, 403 on destroy
    $userPair = $auth->issueTokens('user-10', ['user']);
    $userReq = new Request('GET', '/reports', ['authorization' => 'bearer ' . $userPair->getAccessToken()]);
    assertSame(200, $runPipeline($userReq, 'index')->getStatusCode());
    assertSame(403, $runPipeline($userReq, 'destroy')->getStatusCode());

    // Admin role -> 200 on destroy
    $adminPair = $auth->issueTokens('admin-1', ['admin']);
    $adminReq = new Request('DELETE', '/reports/1', ['Authorization' => 'Bearer ' . $adminPair->getAccessToken()]);
    assertSame(200, $runPipeline($adminReq, 'destroy')->getStatusCode());
});

echo "\nResults: {$passed} passed, {$failed} failed\n";
exit($failed > 0 ? 1 : 0);
