<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Support\EmailUrl;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Lang;

/**
 * @internal
 */
class AuthEmailService
{
    public function verificationUrl(User $notifiable): string
    {
        return EmailUrl::signed('email_verify', $notifiable, $this->verificationExpiresAt(), [
            'hash' => $this->verificationHash($notifiable),
        ]);
    }

    public function verificationHash(User $user): string
    {
        return sha1($user->getEmailForVerification());
    }

    public function verifyEmailMessage(User $notifiable, string $url): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->subject(Lang::get('Verify your email address'))
            ->line(Lang::get('Confirm your email address to finish setting up your account.'))
            ->action(Lang::get('Verify your email address'), $url)
            ->linkExpiresIn(AuthConfig::integer('email_verification.expiry_in_minutes'))
            ->line(Lang::get('If you didn\'t create an account, you can ignore this email.'));
    }

    public function resetUrl(User $notifiable, string $token): string
    {
        return EmailUrl::route('password_reset', [
            'token' => $token,
            'email' => $notifiable->getEmailForPasswordReset(),
        ]);
    }

    public function resetPasswordMessage(User $notifiable, string $token): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->subject(Lang::get('Reset your password'))
            ->line(Lang::get('Choose a new password for your account.'))
            ->action(Lang::get('Reset your password'), $this->resetUrl($notifiable, $token))
            ->linkExpiresIn($this->resetLinkLifetimeInMinutes())
            ->line(Lang::get('If you didn\'t ask for this, you can ignore this email.'));
    }

    protected function verificationExpiresAt(): CarbonInterface
    {
        return Date::now()->addMinutes(AuthConfig::integer('email_verification.expiry_in_minutes'));
    }

    protected function resetLinkLifetimeInMinutes(): int
    {
        $broker = AuthConfig::passwordBroker() ?? Config::string('auth.defaults.passwords');

        return Config::integer('auth.passwords.'.$broker.'.expire');
    }
}
