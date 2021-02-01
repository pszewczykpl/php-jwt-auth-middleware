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
}
