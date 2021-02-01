<?php

declare(strict_types=1);

namespace App\Store;

final class RefreshTokenRecord
{
    /**
     * @param string|int $subject
     * @param string[] $roles
     */
    public function __construct(
        private string $tokenHash,
        private string $familyId,
        private string|int $subject,
        private array $roles,
        private int $expiresAt,
        private bool $revoked = false,
    ) {
    }

    public function getTokenHash(): string
    {
        return $this->tokenHash;
    }

    public function getFamilyId(): string
    {
        return $this->familyId;
    }

    public function getSubject(): string|int
    {
        return $this->subject;
    }
}
