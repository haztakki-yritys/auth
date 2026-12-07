<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

class TwoFactorResetCompleted extends SecurityActivityEvent
{
    public function type(): string
    {
        return 'two_factor_reset_completed';
    }
}
