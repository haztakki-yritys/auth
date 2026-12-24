<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Subject;
use Haztakki\Auth\Enums\Concerns\HasSubject;

enum PasskeyChange: string
{
    use HasSubject;

    #[Subject('haztakki-auth::emails.passkey_changed.subjects.added')]
    case Added = 'added';

    #[Subject('haztakki-auth::emails.passkey_changed.subjects.removed')]
    case Removed = 'removed';
}
