<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Message;
use Haztakki\Auth\Enums\Concerns\HasMessage;

enum SignOutReason: string
{
    use HasMessage;

    #[Message('haztakki-auth::sign_out.reasons.signed_out')]
    case SignedOut = 'signed_out';

    #[Message('haztakki-auth::sign_out.reasons.password_changed')]
    case PasswordChanged = 'password_changed';

    #[Message('haztakki-auth::sign_out.reasons.password_reset')]
    case PasswordReset = 'password_reset';

    #[Message('haztakki-auth::sign_out.reasons.account_reclaimed')]
    case AccountReclaimed = 'account_reclaimed';
}
