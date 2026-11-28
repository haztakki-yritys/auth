<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Message;
use Haztakki\Auth\Enums\Concerns\HasMessage;

enum OneTimeCodePurpose: string
{
    use HasMessage;

    #[Message('Your sign in code is :code')]
    case Login = 'login';

    #[Message('Your verification code is :code')]
    case VerifyPhone = 'verify_phone';

    #[Message('Your phone deletion code is :code')]
    case RemovePhone = 'remove_phone';
}
