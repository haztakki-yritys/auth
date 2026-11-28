<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum UnrecognisedSignInReason: string
{
    case Device = 'device';
    case Location = 'location';
}
