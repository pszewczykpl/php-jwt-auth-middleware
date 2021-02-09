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

    /**
     * @param string|int $subject
     * @param string[] $roles
     * @param array<string, mixed> $customClaims
     */
    public function issueTokens(string|int $subject, array $roles = [], array $customClaims = []): TokenPair
    {
        $familyId = bin2hex(random_bytes(16));
        return $this->mintPair($subject, $roles, $familyId, $customClaims);
    }

    public function refresh(string $rawRefreshToken): TokenPair
    {
        $hash = $this->hashToken($rawRefreshToken);
        $record = $this->refreshStore->findByHash($hash);
        if ($record === null) {
            throw TokenException::revoked('Unknown refresh token');
        }

        if ($record->isRevoked()) {
            // Replay detected: invalidate the entire token family to contain compromise.
            $this->refreshStore->revokeFamily($record->getFamilyId());
            throw TokenException::revoked('Refresh token reuse detected; session family revoked');
        }

        $now = ($this->clock)();
        if ($record->getExpiresAt() <= $now) {
            $this->refreshStore->revokeByHash($hash);
            throw TokenException::expired();
        }

        $this->refreshStore->revokeByHash($hash);
        return $this->mintPair($record->getSubject(), $record->getRoles(), $record->getFamilyId());
    }

    public function logout(string $rawRefreshToken): void
    {
        $hash = $this->hashToken($rawRefreshToken);
        $record = $this->refreshStore->findByHash($hash);
        if ($record !== null) {
            $this->refreshStore->revokeFamily($record->getFamilyId());
        }
    }

    /**
     * @param string|int $subject
     * @param string[] $roles
     * @param array<string, mixed> $customClaims
     */
    private function mintPair(string|int $subject, array $roles, string $familyId, array $customClaims = []): TokenPair
    {
        $now = ($this->clock)();
        $payload = new TokenPayload(
            subject: $subject,
            roles: $roles,
            issuedAt: $now,
            expiresAt: $now + $this->accessTtlSeconds,
            tokenId: bin2hex(random_bytes(12)),
            customClaims: $customClaims,
        );

        $accessToken = $this->signer->sign($payload);
        $rawRefresh = bin2hex(random_bytes(32));

        $this->refreshStore->save(new RefreshTokenRecord(
            tokenHash: $this->hashToken($rawRefresh),
            familyId: $familyId,
            subject: $subject,
            roles: $roles,
            expiresAt: $now + $this->refreshTtlSeconds,
        ));

        return new TokenPair($accessToken, $rawRefresh, $this->accessTtlSeconds);
    }

    private function hashToken(string $rawToken): string
    {
        return hash('sha256', $rawToken);
    }
}
