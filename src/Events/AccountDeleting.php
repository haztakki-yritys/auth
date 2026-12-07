<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\User;
use Illuminate\Foundation\Events\Dispatchable;

class AccountDeleting
{
    use Dispatchable;

    public function __construct(
        public User $user,
    ) {}
}
