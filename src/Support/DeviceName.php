<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Illuminate\Support\Facades\Lang;

/**
 * Turns a user agent into a name people recognise, such as
 * "Safari on macOS". It only knows the common browsers.
 */
class DeviceName
{
    /**
     * @var array<string, string>
     */
    protected static array $browsers = [
        'Edg' => 'Edge',
        'OPR' => 'Opera',
        'SamsungBrowser' => 'Samsung Internet',
        'Firefox' => 'Firefox',
        'FxiOS' => 'Firefox',
        'CriOS' => 'Chrome',
        'Chrome' => 'Chrome',
        'Safari' => 'Safari',
    ];

    /**
     * @var array<string, string>
     */
    protected static array $systems = [
        'iPhone' => 'iPhone',
        'iPad' => 'iPad',
        'Android' => 'Android',
        'CrOS' => 'ChromeOS',
        'Windows' => 'Windows',
        'Macintosh' => 'macOS',
        'Linux' => 'Linux',
    ];

    public static function fromUserAgent(?string $userAgent): string
    {
        $browser = static::match($userAgent, static::$browsers);
        $system = static::match($userAgent, static::$systems);

        return match (true) {
            $browser !== null && $system !== null => Lang::get(':browser on :system', [
                'browser' => $browser,
                'system' => $system,
            ]),
            default => $browser ?? $system ?? Lang::get('Unknown device'),
        };
    }

    /**
     * @param  array<string, string>  $names
     */
    protected static function match(?string $userAgent, array $names): ?string
    {
        foreach ($names as $token => $name) {
            if (is_string($userAgent) && str_contains($userAgent, $token)) {
                return $name;
            }
        }

        return null;
    }
}
