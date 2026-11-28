<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class PasswordChanged extends QueuedMailNotification
{
    public function __construct(public SignOutReason $reason) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice($this->wasReset() ? Lang::get('Your password was reset') : Lang::get('Your password was changed'))
            ->when(Feature::DeviceSessions->isEnabled(), fn (UnbrandedMailMessage $message): UnbrandedMailMessage => $message->line(Lang::get('Your other devices were signed out.')))
            ->resetPasswordAction();
    }

    protected function wasReset(): bool
    {
        return $this->reason === SignOutReason::PasswordReset;
    }
}
