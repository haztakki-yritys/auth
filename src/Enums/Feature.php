<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Illuminate\Support\Facades\Config;

/**
 * The parts of the package an application can switch off under the
 * "features" config. A feature left out of that config is on.
 */
enum Feature: string
{
    case Passkeys = 'passkeys';
    case TwoFactor = 'two_factor';
    case Phone = 'phone';
    case DeviceSessions = 'device_sessions';
    case SignInAlerts = 'sign_in_alerts';

    public function isEnabled(): bool
    {
        return Config::boolean('haztakki-auth.features.' . $this->value, true);
    }

    public function ensureEnabled(): void
    {
        if (! $this->isEnabled()) {
            throw FeatureDisabledException::for($this);
        }
    }
}
