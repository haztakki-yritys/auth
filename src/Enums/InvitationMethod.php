<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum InvitationMethod: string
{
    case Email = 'email';
    case Sms = 'sms';
}
