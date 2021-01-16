<?php

declare(strict_types=1);

namespace App\Token;

use RuntimeException;

final class TokenException extends RuntimeException
{
    public const CODE_MALFORMED = 1001;
    public const CODE_INVALID_SIGNATURE = 1002;
    public const CODE_EXPIRED = 1003;
    public const CODE_NOT_BEFORE = 1004;
    public const CODE_UNSUPPORTED_ALG = 1005;
    public const CODE_REVOKED = 1006;

    public static function malformed(string $reason): self
    {
        return new self('Malformed token: ' . $reason, self::CODE_MALFORMED);
    }

    public static function invalidSignature(): self
    {
        return new self('Invalid token signature', self::CODE_INVALID_SIGNATURE);
    }

    public static function expired(): self
    {
        return new self('Token has expired', self::CODE_EXPIRED);
    }

    public static function notYetValid(): self
    {
        return new self('Token is not valid yet', self::CODE_NOT_BEFORE);
    }

    public static function unsupportedAlgorithm(string $alg): self
    {
        return new self('Unsupported JWT algorithm: ' . $alg, self::CODE_UNSUPPORTED_ALG);
    }

    public static function revoked(string $reason = 'Token has been revoked'): self
    {
        return new self($reason, self::CODE_REVOKED);
    }
}
