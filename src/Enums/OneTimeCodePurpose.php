<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Message;
use Haztakki\Auth\Enums\Concerns\HasMessage;

enum OneTimeCodePurpose: string
{
    use HasMessage;

    #[Message('haztakki-auth::sms.codes.sms_sign_in')]
    case SmsSignIn = 'sms_sign_in';

    #[Message('haztakki-auth::sms.codes.verify_phone')]
    case VerifyPhone = 'verify_phone';

    #[Message('haztakki-auth::sms.codes.remove_phone')]
    case RemovePhone = 'remove_phone';

    case EmailSignIn = 'email_sign_in';

    case NewDevice = 'new_device';
}
