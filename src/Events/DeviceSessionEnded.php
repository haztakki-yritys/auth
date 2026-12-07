<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Models\DeviceSession;
use Illuminate\Foundation\Events\Dispatchable;

class DeviceSessionEnded
{
    use Dispatchable;

    public function __construct(
        public DeviceSession $deviceSession,
        public DeviceSessionEndReason $reason,
    ) {}
}
