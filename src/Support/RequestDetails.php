<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

/**
 * @internal
 */
class RequestDetails
{
    public static function throttleAddress(?string $ip): string
    {
        $ip = static::unmapped($ip);
        $packed = static::packedIpv6($ip);

        if ($packed === null) {
            return (string) $ip;
        }

        return (string) inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    public static function unmapped(?string $ip): ?string
    {
        $packed = static::packedIpv6($ip);

        if ($packed !== null && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            return (string) inet_ntop(substr($packed, 12));
        }

        return $ip;
    }

    public static function ip(?string $ip): ?string
    {
        $ip = Strings::filled($ip);

        return $ip === null ? null : mb_substr($ip, 0, 45);
    }

    public static function userAgent(?string $userAgent): ?string
    {
        $userAgent = Strings::filled($userAgent);

        return $userAgent === null ? null : Strings::filled(mb_substr(mb_convert_encoding($userAgent, 'UTF-8'), 0, 500));
    }

    protected static function packedIpv6(?string $ip): ?string
    {
        $packed = is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? inet_pton($ip) : false;

        return $packed === false ? null : $packed;
    }
}
