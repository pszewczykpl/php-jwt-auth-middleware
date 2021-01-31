<?php

declare(strict_types=1);

namespace App\Store;

final class InMemoryRefreshTokenStore implements RefreshTokenStoreInterface
{
    /** @var array<string, RefreshTokenRecord> */
    private array $records = [];

    public function save(RefreshTokenRecord $record): void
    {
        $this->records[$record->getTokenHash()] = $record;
    }

    public function findByHash(string $tokenHash): ?RefreshTokenRecord
    {
        return $this->records[$tokenHash] ?? null;
    }
}
