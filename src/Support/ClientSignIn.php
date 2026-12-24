<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Enums\SignInResult;
use Illuminate\Support\Str;
use SensitiveParameter;

readonly class ClientSignIn
{
    public function __construct(
        public SignInResult $result,
        #[SensitiveParameter] public ?string $challenge = null,
        public ?NewDeviceToken $token = null,
        #[SensitiveParameter] public ?string $deviceKey = null,
        #[SensitiveParameter] public ?string $trustKey = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'result' => $this->result,
            'challenge' => $this->challenge === null ? null : '[hidden]',
            'token' => $this->token,
            'deviceKey' => $this->deviceKey === null ? null : '[hidden]',
            'trustKey' => $this->trustKey === null ? null : '[hidden]',
        ];
    }

    public function isSignedIn(): bool
    {
        return $this->result === SignInResult::SignedIn;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return array_filter([
            'result' => Str::snake($this->result->name),
            'challenge' => $this->challenge,
            ...($this->token?->toArray() ?? []),
            'device_key' => $this->deviceKey,
            'trust_key' => $this->trustKey,
        ], fn (mixed $value): bool => $value !== null);
    }
}
