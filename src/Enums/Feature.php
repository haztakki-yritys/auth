<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Exceptions\FeatureDisabledException;

enum Feature: string
{
    case AccountDeletion = 'account_deletion';
    case ApiTokens = 'api_tokens';
    case DeviceSessions = 'device_sessions';
    case EmailSignIn = 'email_sign_in';
    case EmailVerification = 'email_verification';
    case Impersonation = 'impersonation';
    case Invitations = 'invitations';
    case NewDeviceVerification = 'new_device_verification';
    case Passkeys = 'passkeys';
    case Phone = 'phone';
    case SecurityLog = 'security_log';
    case SignInAlerts = 'sign_in_alerts';
    case SocialSignIn = 'social_sign_in';
    case TrustedDevices = 'trusted_devices';
    case TwoFactor = 'two_factor';
    case TwoFactorReset = 'two_factor_reset';

    public function isEnabled(): bool
    {
        return AuthConfiguration::boolean('features.'.$this->value);
    }

    public function ensureEnabled(): void
    {
        if (! $this->isEnabled()) {
            throw FeatureDisabledException::for($this);
        }
    }
}
