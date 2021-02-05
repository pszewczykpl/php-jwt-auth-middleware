<?php

declare(strict_types=1);

namespace App\Token;

use Closure;
use JsonException;

final class JwtSigner
{
    private Closure $clock;

    public function __construct(
        private string $secret,
        ?callable $clock = null,
        private int $leewaySeconds = 0,
    ) {
        if (strlen($secret) < 16) {
            throw new \InvalidArgumentException('JWT secret must be at least 16 bytes long');
        }
        if ($leewaySeconds < 0) {
            throw new \InvalidArgumentException('Leeway must be non-negative');
        }
        $this->clock = $clock !== null ? Closure::fromCallable($clock) : static fn (): int => time();
    }

    public function sign(TokenPayload $payload): string
    {
        $header = $this->base64UrlEncode(json_encode(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            JSON_THROW_ON_ERROR
        ));
        $body = $this->base64UrlEncode(json_encode(
            $payload->toArray(),
            JSON_THROW_ON_ERROR
        ));
        $signature = $this->base64UrlEncode(
            hash_hmac('sha256', $header . '.' . $body, $this->secret, true)
        );

        return $header . '.' . $body . '.' . $signature;
    }

    public function verify(string $jwt): TokenPayload
    {
        if (trim($jwt) === '') {
            throw TokenException::malformed('empty token');
        }

        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw TokenException::malformed('expected 3 dot-separated segments');
        }

        [$encodedHeader, $encodedBody, $encodedSignature] = $parts;
        if ($encodedHeader === '' || $encodedBody === '' || $encodedSignature === '') {
            throw TokenException::malformed('empty token segment');
        }

        $header = $this->decodeJsonObject($encodedHeader, 'header');
        $alg = $header['alg'] ?? null;
        if (!is_string($alg) || $alg !== 'HS256') {
            throw TokenException::unsupportedAlgorithm(is_string($alg) ? $alg : 'missing');
        }

        $expectedSig = $this->base64UrlEncode(
            hash_hmac('sha256', $encodedHeader . '.' . $encodedBody, $this->secret, true)
        );
        if (!hash_equals($expectedSig, $encodedSignature)) {
            throw TokenException::invalidSignature();
        }

        $claims = $this->decodeJsonObject($encodedBody, 'payload');
        $payload = TokenPayload::fromArray($claims);
        $now = ($this->clock)();

        if ($payload->getExpiresAt() + $this->leewaySeconds <= $now) {
            throw TokenException::expired();
        }

        if ($payload->getNotBefore() !== null && ($payload->getNotBefore() - $this->leewaySeconds) > $now) {
            throw TokenException::notYetValid();
        }

        return $payload;
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeJsonObject(string $segment, string $label): array
    {
        try {
            $decoded = json_decode($this->base64UrlDecode($segment), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw TokenException::malformed('invalid JSON ' . $label);
        }

        if (!is_array($decoded)) {
            throw TokenException::malformed($label . ' must be a JSON object');
        }

        return $decoded;
    }

    private function base64UrlEncode(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private function base64UrlDecode(string $encoded): string
    {
        $remainder = strlen($encoded) % 4;
        if ($remainder > 0) {
            $encoded .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode(strtr($encoded, '-_', '+/'), true);
        if ($decoded === false) {
            throw TokenException::malformed('invalid base64url segment');
        }

        return $decoded;
    }
}
