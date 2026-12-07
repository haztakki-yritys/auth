<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\Concerns\RetriesWithConfiguredBackoff;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueueAfterCommit;

class QueuedResetPassword extends ResetPassword implements ShouldBeEncrypted, ShouldQueueAfterCommit
{
    use Queueable;
    use RetriesWithConfiguredBackoff;
}
