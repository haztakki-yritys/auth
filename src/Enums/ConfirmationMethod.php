<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum ConfirmationMethod: string
{
    case Password = 'password';
    case TwoFactor = 'two_factor';
    case Passkey = 'passkey';
    case Social = 'social';
    case Custom = 'custom';
}
