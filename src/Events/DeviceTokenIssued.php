<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;

/**
 * Dispatched once the sign-in is saved, so listeners never hear of one that failed part-way.
 */
class DeviceTokenIssued extends SecurityActivityEvent implements ShouldDispatchAfterCommit
{
    public function __construct(
        User $user,
        public DeviceSession $device,
    ) {
        parent::__construct($user);
    }

    public function type(): string
    {
        return 'device_token_issued';
    }

    public function details(): array
    {
        return [
            'device' => $this->device->identifier(),
            'client_name' => $this->device->client_name,
            'device_name' => $this->device->device_name,
            'bound' => $this->device->isBound(),
        ];
    }
}
