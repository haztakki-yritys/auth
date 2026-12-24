<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Illuminate\Contracts\Translation\HasLocalePreference;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;

// Chooses an SMS's language as notify() chooses one for an email.
/**
 * @internal
 */
class RecipientLocale
{
    protected static ?string $applicationLocale = null;

    // Kept as the application boots, because `App::setLocale()` rewrites `app.locale` for the request.
    public static function rememberApplicationLocale(string $locale): void
    {
        static::$applicationLocale = $locale;
    }

    // The current request's locale suits a code the recipients asked for
    // themselves. When someone else sends it, use forSomeoneElse().
    public static function for(object $recipient, ?string $fallback = null): string
    {
        $preferred = $recipient instanceof HasLocalePreference ? $recipient->preferredLocale() : null;

        return Strings::filled($preferred) ?? $fallback ?? App::getLocale();
    }

    // A message someone else sends must never come in the sender's language.
    public static function forSomeoneElse(object $recipient): string
    {
        return static::for($recipient, static::$applicationLocale ?? Config::string('app.locale'));
    }
}
