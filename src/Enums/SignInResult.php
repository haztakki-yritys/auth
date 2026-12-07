<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum SignInResult
{
    case SignedIn;
    case TwoFactorRequired;
    case DeviceVerificationRequired;
}
