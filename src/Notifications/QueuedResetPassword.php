<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueueAfterCommit;

/**
 * Laravel's reset email, queued so the response time doesn't show
 * whether the email address has an account.
 */
class QueuedResetPassword extends ResetPassword implements ShouldQueueAfterCommit
{
    use Queueable;
}
