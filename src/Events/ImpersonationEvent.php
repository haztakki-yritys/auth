<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\User;

abstract class ImpersonationEvent extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public User $impersonator,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return [
            'impersonator' => $this->impersonator->identifier(),
        ];
    }
}
