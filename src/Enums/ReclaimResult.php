<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum ReclaimResult: string
{
    case Reclaimed = 'reclaimed';
    case ReclaimedTwoFactorKept = 'reclaimed_two_factor_kept';
    case ReclaimedTwoFactorRemoved = 'reclaimed_two_factor_removed';
    case AlreadyReclaimed = 'already_reclaimed';
    case Failed = 'failed';

    public function reclaimed(): bool
    {
        return in_array($this, [self::Reclaimed, self::ReclaimedTwoFactorKept, self::ReclaimedTwoFactorRemoved], true);
    }
}
