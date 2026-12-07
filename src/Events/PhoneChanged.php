<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Enums\PhoneChange;
use Haztakki\Auth\Models\User;

class PhoneChanged extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public PhoneChange $change,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['change' => $this->change->value];
    }

    public function type(): string
    {
        return 'phone_changed';
    }
}
