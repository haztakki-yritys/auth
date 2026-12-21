<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Illuminate\Contracts\Translation\HasLocalePreference;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;

/**
 * The language to write an SMS in, as notify() chooses one for an email.
 *
 * @internal
 */
class RecipientLocale
{
    protected static ?string $applicationLocale = null;

    /**
     * Kept as the application boots, because App::setLocale() rewrites app.locale for the request.
     */
    public static function rememberApplicationLocale(string $locale): void
    {
        static::$applicationLocale = $locale;
    }

    /**
     * The recipient's preferred locale, or else the one given, or else the current request's,
     * which suits a code the recipient asked for themselves. Use forSomeoneElse()
     * when the sender is someone else.
     */
    public static function for(object $recipient, ?string $fallback = null): string
    {
        $preferred = $recipient instanceof HasLocalePreference ? $recipient->preferredLocale() : null;

        return Strings::filled($preferred) ?? $fallback ?? App::getLocale();
    }

    /**
     * For a message someone else sends, which must never come in the sender's language.
     */
    public static function forSomeoneElse(object $recipient): string
    {
        return static::for($recipient, static::$applicationLocale ?? Config::string('app.locale'));
    }
}
