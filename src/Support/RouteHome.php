<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Contracts\Home;
use Haztakki\Auth\Models\User;
use Illuminate\Support\Facades\URL;

/**
 * Sends everyone to the same named route.
 */
class RouteHome implements Home
{
    public function __construct(protected string $route) {}

    public function url(User $user): string
    {
        return URL::route($this->route);
    }
}
