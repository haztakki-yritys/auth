<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

enum FirstFactor: string
{
    case Password = 'password';
    case SmsCode = 'sms_code';
    case EmailCode = 'email_code';
    case PasswordReset = 'password_reset';
    case EmailLink = 'email_link';
    case Social = 'social';
    case SocialWithVerifiedEmail = 'social_with_verified_email';
    case Custom = 'custom';

    public function provesMailbox(): bool
    {
        return in_array($this, [self::EmailCode, self::EmailLink, self::PasswordReset, self::SocialWithVerifiedEmail], true);
    }
}
