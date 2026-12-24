<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum TokenKeyUse: string
{
    case Tokens = 'haztakki-auth/tokens/v1';
    case Challenges = 'haztakki-auth/challenges/v1';
    case DeviceKeys = 'haztakki-auth/device-keys/v1';
    case TrustKeys = 'haztakki-auth/trust-keys/v1';
    case DpopNonces = 'haztakki-auth/dpop-nonces/v1';
    case KeyId = 'haztakki-auth/key-id/v1';
}
