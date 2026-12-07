<?php

declare(strict_types=1);

namespace Haztakki\Auth\Contracts;

use Haztakki\Auth\Models\User;

interface RedirectAfterSignIn
{
    public function url(User $user): string;
}
