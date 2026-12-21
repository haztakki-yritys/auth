<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum ChallengeType: string
{
    case TwoFactor = 'two_factor';
    case Device = 'device';
    case Passkey = 'passkey';
    case PasskeyRegistration = 'passkey_registration';
    case PasskeyConfirmation = 'passkey_confirmation';

    /**
     * Whether the challenge is a sign-in waiting for a code, which names the person it's for.
     */
    public function awaitsCode(): bool
    {
        return $this === self::TwoFactor || $this === self::Device;
    }
}
