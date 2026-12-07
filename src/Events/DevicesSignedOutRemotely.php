<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Models\User;

class DevicesSignedOutRemotely extends SecurityActivityEvent
{
    /**
     * @param  list<string>  $devices
     */
    public function __construct(
        User $user,
        public array $devices,
        public SignOutReason $reason,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['devices' => $this->devices, 'reason' => $this->reason->value];
    }

    public function type(): string
    {
        return 'devices_signed_out';
    }
}
