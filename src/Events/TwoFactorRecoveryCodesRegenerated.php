<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

class TwoFactorRecoveryCodesRegenerated extends SecurityActivityEvent
{
    public function type(): string
    {
        return 'two_factor_recovery_codes_regenerated';
    }
}
