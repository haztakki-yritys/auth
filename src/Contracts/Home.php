<?php

declare(strict_types=1);

namespace Haztakki\Auth\Contracts;

use Haztakki\Auth\Models\User;

/**
 * Where a person is sent after signing in. Set a class that
 * implements this as "home" when it depends on the person.
 */
interface Home
{
    public function url(User $user): string;
}
