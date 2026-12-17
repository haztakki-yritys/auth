<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Models\DeviceSession;
use SensitiveParameter;

/**
 * A token just issued. This is the only time the plain token exists, as only its HMAC is stored.
 */
readonly class NewDeviceToken
{
    public function __construct(
        #[SensitiveParameter] public string $token,
        public DeviceSession $device,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'token' => '[hidden]',
            'device' => $this->device->identifier(),
        ];
    }

    public function type(): string
    {
        return $this->device->isBound() ? 'DPoP' : 'Bearer';
    }

    /**
     * @return array{token: string, token_type: string, device: string, expires_at: string|null, abilities: list<string>}
     */
    public function toArray(): array
    {
        return [
            'token' => $this->token,
            'token_type' => $this->type(),
            'device' => $this->device->identifier(),
            'expires_at' => $this->device->expires_at?->toIso8601String(),
            'abilities' => $this->device->abilities ?? [],
        ];
    }
}
