<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Carbon\CarbonInterface;
use DateTimeZone;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Contracts\HasTimezonePreference;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Throwable;

/**
 * @internal
 */
class MailTime
{
    public static function format(CarbonInterface $time, ?object $recipient = null): string
    {
        return static::write($time, AuthConfiguration::mailTimeFormat(), $recipient);
    }

    public static function date(CarbonInterface $time, ?object $recipient = null): string
    {
        return static::write($time, AuthConfiguration::mailDateFormat(), $recipient);
    }

    public static function timezone(?object $recipient): string
    {
        $preferred = $recipient instanceof HasTimezonePreference ? Strings::filled($recipient->preferredTimezone()) : null;

        if ($preferred !== null) {
            try {
                return (new DateTimeZone($preferred))->getName();
            } catch (Throwable) {
                // A bad zone in a column must never stop a security email.
            }
        }

        return AuthConfiguration::mailTimezone();
    }

    protected static function write(CarbonInterface $time, string $format, ?object $recipient): string
    {
        // Laravel renders a notification inside its recipient's own locale, and
        // Carbon writes nothing for a locale it doesn't know, so fall back.
        return $time->copy()
            ->setTimezone(static::timezone($recipient))
            ->locale(App::getLocale(), ...static::fallbackLocales())
            ->isoFormat($format);
    }

    /**
     * @return list<string>
     */
    protected static function fallbackLocales(): array
    {
        $fallback = Config::get('app.fallback_locale');

        return array_values(array_unique(array_filter([is_string($fallback) ? $fallback : null, 'en'])));
    }
}
