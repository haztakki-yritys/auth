<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Models\User;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Date;

/**
 * @internal
 */
class UserCookie
{
    /**
     * @param  array<string, scalar|null>  $payload
     */
    public static function queue(string $name, User $user, ?int $until, array $payload): void
    {
        Cookie::queue(Cookie::make(
            $name,
            Crypt::encryptString((string) json_encode([
                ...$payload,
                'user' => (string) $user->getAuthIdentifier(),
                'until' => $until,
            ])),
            static::minutesUntil($until),
        ));
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function read(Request $request, string $name, User $user): ?array
    {
        $cookie = $request->cookie($name);

        if (! is_string($cookie) || $cookie === '') {
            return null;
        }

        try {
            $value = json_decode(Crypt::decryptString($cookie), true);
        } catch (DecryptException) {
            return null;
        }

        if (! is_array($value) || ($value['user'] ?? null) !== (string) $user->getAuthIdentifier()) {
            return null;
        }

        $until = $value['until'] ?? null;

        if ($until !== null && (! is_int($until) || $until <= Date::now()->getTimestamp())) {
            return null;
        }

        unset($value['user']);

        return $value;
    }

    public static function forget(string $name): void
    {
        Cookie::queue(Cookie::forget($name));
    }

    public static function minutesUntil(?int $until): int
    {
        return $until === null
            ? static::browserCookieLimitInMinutes()
            : max(1, (int) ceil(($until - Date::now()->getTimestamp()) / 60));
    }

    // Browsers cap a cookie's lifetime at 400 days.
    public static function browserCookieLimitInMinutes(): int
    {
        return 60 * 24 * 400;
    }
}
