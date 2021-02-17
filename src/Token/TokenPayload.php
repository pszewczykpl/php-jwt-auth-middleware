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

    public function getNotBefore(): ?int
    {
        return $this->notBefore;
    }

    /**
     * @return array<string, mixed>
     */
    public function getCustomClaims(): array
    {
        return $this->customClaims;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $claims = $this->customClaims;
        $claims['sub'] = $this->subject;
        $claims['roles'] = array_values($this->roles);
        $claims['iat'] = $this->issuedAt;
        $claims['exp'] = $this->expiresAt;
        $claims['jti'] = $this->tokenId;

        if ($this->notBefore !== null) {
            $claims['nbf'] = $this->notBefore;
        }

        return $claims;
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        if (!isset($data['sub'], $data['iat'], $data['exp'], $data['jti'])) {
            throw TokenException::malformed('missing required claims');
        }

        if (!is_string($data['sub']) && !is_int($data['sub'])) {
            throw TokenException::malformed('sub claim must be string or int');
        }

        if (!is_int($data['iat']) || !is_int($data['exp']) || !is_string($data['jti'])) {
            throw TokenException::malformed('invalid standard claim types');
        }

        $roles = [];
        if (isset($data['roles'])) {
            if (!is_array($data['roles'])) {
                throw TokenException::malformed('roles claim must be an array');
            }
            foreach ($data['roles'] as $role) {
                if (!is_string($role)) {
                    throw TokenException::malformed('every role must be a string');
                }
                $roles[] = $role;
            }
        }

        $notBefore = null;
        if (isset($data['nbf'])) {
            if (!is_int($data['nbf'])) {
                throw TokenException::malformed('nbf claim must be an integer');
            }
            $notBefore = $data['nbf'];
        }

        $reserved = ['sub', 'roles', 'iat', 'exp', 'jti', 'nbf'];
        $custom = [];
        foreach ($data as $key => $value) {
            if (!in_array($key, $reserved, true)) {
                $custom[$key] = $value;
            }
        }

        return new self(
            subject: $data['sub'],
            roles: $roles,
            issuedAt: $data['iat'],
            expiresAt: $data['exp'],
            tokenId: $data['jti'],
            notBefore: $notBefore,
            customClaims: $custom,
        );
    }
}
