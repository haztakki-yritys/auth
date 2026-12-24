<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Subject;
use Haztakki\Auth\Enums\Concerns\HasSubject;

enum TwoFactorChange: string
{
    use HasSubject;

    #[Subject('haztakki-auth::emails.two_factor_changed.subjects.enabled')]
    case Enabled = 'enabled';

    #[Subject('haztakki-auth::emails.two_factor_changed.subjects.disabled')]
    case Disabled = 'disabled';
}
