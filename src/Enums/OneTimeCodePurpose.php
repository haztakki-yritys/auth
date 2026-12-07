<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Message;
use Haztakki\Auth\Enums\Concerns\HasMessage;

enum OneTimeCodePurpose: string
{
    use HasMessage;

    #[Message('Your sign-in code is :code')]
    case SmsSignIn = 'sms_sign_in';

    #[Message('Your verification code is :code')]
    case VerifyPhone = 'verify_phone';

    #[Message('Your code to remove this phone number is :code')]
    case RemovePhone = 'remove_phone';

    case EmailSignIn = 'email_sign_in';

    case NewDevice = 'new_device';
}
