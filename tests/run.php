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
