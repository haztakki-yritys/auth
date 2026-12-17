<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;

/**
 * A token signed itself out, or was revoked by DeviceTokenService::revokeAll(). Remote sign-outs are DevicesSignedOutRemotely.
 */
class DeviceTokenRevoked extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public DeviceSession $device,
        public DeviceSessionEndReason $reason,
    ) {
        parent::__construct($user);
    }

    public function type(): string
    {
        return 'device_token_revoked';
    }

    public function details(): array
    {
        return [
            'device' => $this->device->identifier(),
            'client_name' => $this->device->client_name,
            'device_name' => $this->device->device_name,
            'reason' => $this->reason->value,
        ];
    }
}
