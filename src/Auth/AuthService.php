<?php

declare(strict_types=1);

namespace App\Auth;

use App\Store\RefreshTokenRecord;
use App\Store\RefreshTokenStoreInterface;
use App\Token\JwtSigner;
use App\Token\TokenException;
use App\Token\TokenPayload;
use Closure;

final class AuthService
{
    private Closure $clock;

    public function __construct(
        private JwtSigner $signer,
        private RefreshTokenStoreInterface $refreshStore,
        private int $accessTtlSeconds = 900,
        private int $refreshTtlSeconds = 604800,
        ?callable $clock = null,
    ) {
        $this->clock = $clock !== null ? Closure::fromCallable($clock) : static fn (): int => time();
    }
}
