<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;

/**
 * A real token bound to a DPoP key came without a good proof from that key. It can mean someone has a copy of
 * the token but not the key, or an application whose clock is wrong. Fired at most once an hour per token.
 */
class DeviceTokenProofFailed extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public DeviceSession $device,
        public string $reason,
    ) {
        parent::__construct($user);
    }

    public function type(): string
    {
        return 'device_token_proof_failed';
    }

    public function details(): array
    {
        return [
            'device' => $this->device->identifier(),
            'client_name' => $this->device->client_name,
            'device_name' => $this->device->device_name,
            'reason' => $this->reason,
        ];
    }
}
