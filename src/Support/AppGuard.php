<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

/**
 * @internal
 */
readonly class AppGuard
{
    public function __construct(public string $name) {}

    public function is(string $guard): bool
    {
        return $guard === $this->name;
    }
}
