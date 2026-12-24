<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfiguration;

// The default guard as it was at boot, before an authentication middleware switched it.
/**
 * @internal
 */
readonly class ApplicationGuard
{
    public function __construct(public string $name) {}

    public function is(string $guard): bool
    {
        return $guard === AuthConfiguration::guard();
    }
}
