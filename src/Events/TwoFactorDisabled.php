<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

class TwoFactorDisabled extends SecurityActivityEvent
{
    public function type(): string
    {
        return 'two_factor_disabled';
    }
}
