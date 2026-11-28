<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Subject;
use Haztakki\Auth\Enums\Concerns\HasSubject;

enum TwoFactorChange: string
{
    use HasSubject;

    #[Subject('Two-factor authentication was turned on')]
    case Enabled = 'enabled';

    #[Subject('Two-factor authentication was turned off')]
    case Disabled = 'disabled';
}
