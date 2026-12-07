<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

class TwoFactorResetCancelled extends SecurityActivityEvent
{
    public function type(): string
    {
        return 'two_factor_reset_cancelled';
    }
}
