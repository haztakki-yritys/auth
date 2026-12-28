<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Illuminate\Foundation\Events\Dispatchable;

class AccountDeleted
{
    use Dispatchable;

    public function __construct(
        public int|string $userKey,
        public ?string $email,
    ) {}
}
