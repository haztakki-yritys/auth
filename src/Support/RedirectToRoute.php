<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Contracts\RedirectAfterSignIn;
use Haztakki\Auth\Models\User;
use Illuminate\Support\Facades\URL;

/**
 * @internal
 */
class RedirectToRoute implements RedirectAfterSignIn
{
    public function __construct(protected string $route) {}

    public function url(User $user): string
    {
        return URL::route($this->route);
    }
}
