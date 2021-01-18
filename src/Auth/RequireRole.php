<?php

declare(strict_types=1);

namespace App\Auth;

use Attribute;

#[Attribute(Attribute::TARGET_CLASS | Attribute::TARGET_METHOD | Attribute::IS_REPEATABLE)]
final class RequireRole
{
    /** @var string[] */
    private array $roles;

    public function __construct(string ...$roles)
    {
        if ($roles === []) {
            throw new \InvalidArgumentException('RequireRole requires at least one role');
        }
        $this->roles = $roles;
    }

    /**
     * @return string[]
     */
    public function getRoles(): array
    {
        return $this->roles;
    }
}
