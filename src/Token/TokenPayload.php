<?php

declare(strict_types=1);

namespace App\Token;

final class TokenPayload
{
    /**
     * @param string|int $subject
     * @param string[] $roles
     * @param array<string, mixed> $customClaims
     */
    public function __construct(
        private string|int $subject,
        private array $roles,
        private int $issuedAt,
        private int $expiresAt,
        private string $tokenId,
        private ?int $notBefore = null,
        private array $customClaims = [],
    ) {
    }

    public function getSubject(): string|int
    {
        return $this->subject;
    }

    /**
     * @return string[]
     */
    public function getRoles(): array
    {
        return $this->roles;
    }

    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles, true);
    }

    public function getIssuedAt(): int
    {
        return $this->issuedAt;
    }

    public function getExpiresAt(): int
    {
        return $this->expiresAt;
    }

    public function getTokenId(): string
    {
        return $this->tokenId;
    }
}
