<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfig;

/**
 * The application's default guard as it was at boot.
 *
 * @internal
 */
readonly class AppGuard
{
    public function __construct(public string $name) {}

    /**
     * Whether it's the guard people sign in on, which is this one unless another is configured.
     */
    public function is(string $guard): bool
    {
        return $guard === AuthConfig::guard();
    }
}
