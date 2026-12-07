<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\User;

class DeviceTrusted extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public int $days,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['days' => $this->days];
    }

    public function type(): string
    {
        return 'device_trusted';
    }
}
