<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications\Messages;

use Haztakki\Auth\AuthConfig;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

/**
 * A plain message with no Laravel header, footer, greeting or sign-off.
 */
class UnbrandedMailMessage extends MailMessage
{
    public function __construct()
    {
        $this->view([
            'html' => $this->configuredView('html'),
            'text' => $this->configuredView('text'),
        ]);
    }

    /**
     * Every security notice opens with what happened, as the subject
     * and again as the first line, so the two always agree.
     */
    public function notice(string $summary): static
    {
        return $this
            ->subject($summary)
            ->line($summary . '.');
    }

    /**
     * For changes to how someone signs in, such as their email address,
     * password or phone number, and for sign-ins from somewhere new.
     */
    public function resetPasswordAction(?string $warning = null): static
    {
        return $this
            ->line($warning ?? Lang::get('If you didn\'t do this, reset your password now.'))
            ->action(Lang::get('Reset your password'), AuthConfig::route('password_request'));
    }

    /**
     * For changes to security settings, such as two-factor
     * authentication and passkeys.
     */
    public function reviewSecurityAction(): static
    {
        return $this
            ->line(Lang::get('If you didn\'t do this, review your security settings now.'))
            ->action(Lang::get('Review your security settings'), AuthConfig::route('security'));
    }

    /**
     * @param  array<string, string>  $rows
     */
    public function details(array $rows): static
    {
        return $this->line(new MailDetails($rows));
    }

    /**
     * @return view-string
     */
    protected function configuredView(string $format): string
    {
        /** @var view-string */
        return AuthConfig::string('mail.views.' . $format);
    }
}
