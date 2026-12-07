<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum ChallengeType: string
{
    case TwoFactor = 'two_factor';
    case Device = 'device';
}
