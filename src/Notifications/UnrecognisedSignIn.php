<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Carbon\CarbonInterface;
use Haztakki\Auth\Enums\UnrecognisedSignInReason;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Support\DeviceName;
use Haztakki\Auth\Support\MailTime;
use Haztakki\Auth\Support\Strings;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Lang;
use Locale;

class UnrecognisedSignIn extends QueuedMailNotification
{
    public function __construct(
        public UnrecognisedSignInReason $reason,
        public CarbonInterface $signedInAt,
        public ?string $ip,
        public ?string $userAgent,
        public ?string $country,
        public ?string $provider = null,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice($this->summary())
            ->details($this->details($notifiable))
            ->resetPasswordAction(Lang::get('haztakki-auth::emails.unrecognised_sign_in.warning'));
    }

    protected function summary(): string
    {
        return Lang::get($this->reason === UnrecognisedSignInReason::Location && $this->location() !== null
            ? 'haztakki-auth::emails.unrecognised_sign_in.subjects.country'
            : 'haztakki-auth::emails.unrecognised_sign_in.subjects.device');
    }

    /**
     * @return array<string, string>
     */
    protected function details(object $notifiable): array
    {
        return array_filter([
            Lang::get('haztakki-auth::emails.unrecognised_sign_in.details.time') => $this->time($notifiable),
            Lang::get('haztakki-auth::emails.unrecognised_sign_in.details.ip_address') => $this->ip,
            Lang::get('haztakki-auth::emails.unrecognised_sign_in.details.device') => DeviceName::fromUserAgent($this->userAgent),
            Lang::get('haztakki-auth::emails.unrecognised_sign_in.details.location') => $this->location(),
            Lang::get('haztakki-auth::emails.unrecognised_sign_in.details.provider') => $this->provider,
        ], is_string(...));
    }

    protected function time(object $notifiable): string
    {
        return MailTime::format($this->signedInAt, $notifiable);
    }

    protected function location(): ?string
    {
        if (! is_string($this->country) || preg_match('/^[A-Za-z]{2}$/', $this->country) !== 1) {
            return null;
        }

        $name = Locale::getDisplayRegion('-'.$this->country, App::getLocale());

        return $this->flag().' '.(Strings::filled($name) ?? strtoupper($this->country));
    }

    protected function flag(): string
    {
        return implode('', array_map(
            fn (string $letter): string => (string) mb_chr(0x1F1E6 + ord($letter) - ord('A')),
            str_split(strtoupper((string) $this->country)),
        ));
    }
}
