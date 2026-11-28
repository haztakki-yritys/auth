<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Subject;
use Haztakki\Auth\Enums\Concerns\HasSubject;

enum PhoneChange: string
{
    use HasSubject;

    #[Subject('Your phone number was added')]
    case Added = 'added';

    #[Subject('Your phone number was changed')]
    case Replaced = 'replaced';

    #[Subject('Your phone number was removed')]
    case Removed = 'removed';
}
