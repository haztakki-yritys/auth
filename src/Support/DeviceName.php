<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Models\DeviceSession;
use Illuminate\Support\Facades\Lang;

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

    /**
     * A name for a device in the devices list: the application and the device it said it runs on, or the browser.
     */
    public static function for(DeviceSession $device): string
    {
        if (! $device->isToken()) {
            return static::fromUserAgent($device->user_agent);
        }

        $names = array_values(array_filter([static::clean($device->device_name), static::clean($device->client_name)], fn (?string $name): bool => $name !== null));

        return $names === [] ? static::fromUserAgent($device->user_agent) : implode(' · ', $names);
    }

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
     * The application chooses these names, so anything that isn't printable is dropped.
     */
    protected static function clean(?string $name): ?string
    {
        $name = is_string($name) ? trim((string) preg_replace('/[^\P{C}]+/u', ' ', $name)) : '';

        return $name === '' ? null : $name;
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
