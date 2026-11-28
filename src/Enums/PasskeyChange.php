<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Subject;
use Haztakki\Auth\Enums\Concerns\HasSubject;

enum PasskeyChange: string
{
    use HasSubject;

    #[Subject('A passkey was added')]
    case Added = 'added';

    #[Subject('A passkey was removed')]
    case Removed = 'removed';
}
