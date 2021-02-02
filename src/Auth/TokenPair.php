<?php

declare(strict_types=1);

namespace App\Auth;

final class TokenPair
{
    public function __construct(
        private string $accessToken,
        private string $refreshToken,
        private int $expiresIn,
    ) {
    }

    public function getAccessToken(): string
    {
        return $this->accessToken;
    }

    public function getRefreshToken(): string
    {
        return $this->refreshToken;
    }

    public function getExpiresIn(): int
    {
        return $this->expiresIn;
    }
}
