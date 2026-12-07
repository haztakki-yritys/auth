<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\User;
use Illuminate\Foundation\Events\Dispatchable;

abstract class SecurityActivityEvent implements SecurityActivity
{
    use Dispatchable;

    public function __construct(public User $user) {}

    public function user(): User
    {
        return $this->user;
    }

    abstract public function type(): string;

    /**
     * @return array<string, scalar|list<string>|null>
     */
    public function details(): array
    {
        return [];
    }
}
