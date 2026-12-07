<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Models\User;

class IdentityConfirmed extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public ConfirmationMethod $method,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['method' => $this->method->value];
    }

    public function type(): string
    {
        return 'identity_confirmed';
    }
}
