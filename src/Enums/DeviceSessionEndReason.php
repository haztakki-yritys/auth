<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum DeviceSessionEndReason: string
{
    case SignedOut = 'signed_out';
    case SignedOutRemotely = 'signed_out_remotely';
    case Expired = 'expired';
    case AccountDeleted = 'account_deleted';
}
