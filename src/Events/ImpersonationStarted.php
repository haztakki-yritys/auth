<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

class ImpersonationStarted extends ImpersonationEvent
{
    public function type(): string
    {
        return 'impersonation_started';
    }
}
