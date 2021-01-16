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
}
