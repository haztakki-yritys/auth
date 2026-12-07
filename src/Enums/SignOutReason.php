<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\Attributes\Message;
use Haztakki\Auth\Enums\Concerns\HasMessage;

enum SignOutReason: string
{
    use HasMessage;

    #[Message('You were signed out.')]
    case SignedOut = 'signed_out';

    #[Message('You have been signed out because your password was changed.')]
    case PasswordChanged = 'password_changed';

    #[Message('You have been signed out because your password was reset.')]
    case PasswordReset = 'password_reset';

    #[Message('You have been signed out because the account was reclaimed by its previous email address.')]
    case AccountReclaimed = 'account_reclaimed';
}
