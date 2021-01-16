<?php

declare(strict_types=1);

namespace App\Store;

interface RefreshTokenStoreInterface
{
    public function save(RefreshTokenRecord $record): void;

    public function findByHash(string $tokenHash): ?RefreshTokenRecord;

    public function revokeByHash(string $tokenHash): void;

    public function revokeFamily(string $familyId): void;
}
