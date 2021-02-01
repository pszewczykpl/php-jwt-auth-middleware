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
}
