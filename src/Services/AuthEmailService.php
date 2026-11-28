<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\URL;

/**
 * Builds Laravel's own verify email and reset password emails in the
 * package's plain style.
 */
class AuthEmailService
{
    public function verificationUrl(User $notifiable): string
    {
        return URL::temporarySignedRoute(AuthConfig::routeName('verify_email'), $this->verificationExpiresAt(), [
            'user' => $notifiable->identifier(),
            'hash' => sha1($notifiable->getEmailForVerification()),
        ]);
    }

    public function verifyEmailMessage(User $notifiable, string $url): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->subject(Lang::get('Verify your email address'))
            ->line(Lang::get('Confirm your email address to finish setting up your account.'))
            ->action(Lang::get('Verify your email address'), $url)
            ->line(Lang::get('This link expires in :count minutes.', [
                'count' => AuthConfig::integer('email_verification.expire'),
            ]))
            ->line(Lang::get('If you didn\'t create an account, you can ignore this email.'));
    }

    public function resetPasswordMessage(User $notifiable, string $token): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->subject(Lang::get('Reset your password'))
            ->line(Lang::get('Choose a new password for your account.'))
            ->action(Lang::get('Reset your password'), AuthConfig::route('password_reset', [
                'token' => $token,
                'email' => $notifiable->getEmailForPasswordReset(),
            ]))
            ->line(Lang::get('This link expires in :count minutes.', [
                'count' => $this->resetLinkLifetimeInMinutes(),
            ]))
            ->line(Lang::get('If you didn\'t ask for this, you can ignore this email.'));
    }

    protected function verificationExpiresAt(): CarbonInterface
    {
        return Date::now()->addMinutes(AuthConfig::integer('email_verification.expire'));
    }

    protected function resetLinkLifetimeInMinutes(): int
    {
        $broker = Config::string('auth.defaults.passwords');

        return Config::integer('auth.passwords.' . $broker . '.expire');
    }
}
