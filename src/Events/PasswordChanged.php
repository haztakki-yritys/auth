<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

class PasswordChanged extends SecurityActivityEvent
{
    public function type(): string
    {
        return 'password_changed';
    }
}
