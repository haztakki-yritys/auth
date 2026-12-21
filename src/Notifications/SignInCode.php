<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class SignInCode extends QueuedMailNotification
{
    public function __construct(
        public OneTimeCodePurpose $purpose,
        public string $code,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        $message = (new UnbrandedMailMessage)
            ->notice($this->purpose === OneTimeCodePurpose::NewDevice
                ? Lang::get('Confirm it\'s you signing in')
                : Lang::get('Your sign-in code'))
            ->line(Lang::choice('Your code is :code. It lasts :count minute.|Your code is :code. It lasts :count minutes.', AuthConfig::integer('one_time_codes.expiry_in_minutes'), [
                'code' => $this->code,
            ]));

        return $this->purpose === OneTimeCodePurpose::NewDevice
            ? $message->resetPasswordAction(Lang::get('If this wasn\'t you, someone has your password. Reset it now.'))
            : $message->line(Lang::get('If you didn\'t ask for this, you can ignore this email.'));
    }
}
