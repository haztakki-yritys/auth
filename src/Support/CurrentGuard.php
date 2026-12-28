<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Guards\TokenGuard;
use Haztakki\Auth\Models\User;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Session;
use LogicException;

/**
 * @internal
 */
class CurrentGuard
{
    // A token guard chosen by the route's middleware comes
    // first, so an application's token is what counts.
    // Otherwise the configured guard, or, with none,
    // the default guard as the route's middleware
    // left it, such as the one auth:admin sets.
    public static function name(): string
    {
        $default = Auth::getDefaultDriver();

        if (in_array($default, TokenGuards::names(), true)) {
            return $default;
        }

        return AuthConfig::configuredGuard() ?? $default;
    }

    public static function get(): Guard
    {
        return Auth::guard(static::name());
    }

    public static function user(): ?User
    {
        $user = static::get()->user();

        return $user instanceof User ? $user : null;
    }

    public static function provider(): UserProvider
    {
        $guard = static::get();

        if ($guard instanceof SessionGuard || $guard instanceof TokenGuard) {
            return $guard->getProvider();
        }

        throw new LogicException(sprintf('The [%s] guard has no user provider that Auth can check passwords with.', static::name()));
    }

    public static function signIn(User $user, bool $remember): void
    {
        $guard = static::session() ?? throw new LogicException(sprintf('Signing in needs a session guard, and [%s] isn\'t one.', static::name()));

        $guard->login($user, $remember);
    }

    public static function signOut(): void
    {
        static::session()?->logout();
    }

    public static function signOutThisDevice(): void
    {
        static::session()?->logoutCurrentDevice();

        static::endSession();
    }

    // A shared session keeps the default guard's part, and forgets only the package's.
    public static function endSession(): void
    {
        static::clearSession();

        Session::regenerateToken();
    }

    public static function clearSession(): void
    {
        if (! static::sharesSession()) {
            Session::invalidate();

            return;
        }

        Session::forget(static::sessionKeys());

        Session::regenerate(true);
    }

    // The application's default guard may keep its own sign-in in the session that
    // the configured guard uses, as a game's players do while staff use "web".
    public static function sharesSession(): bool
    {
        $configured = AuthConfig::configuredGuard();

        $default = App::make(ApplicationGuard::class)->name;

        return $configured !== null && $configured !== $default && Auth::guard($default) instanceof SessionGuard;
    }

    /**
     * @return list<string>
     */
    public static function sessionKeys(): array
    {
        $guard = Auth::guard(AuthConfig::guard());

        return [
            ...$guard instanceof SessionGuard ? [$guard->getName()] : [],
            'password_hash_'.AuthConfig::guard(),
            'auth.password_confirmed_at',
            'haztakki-auth',
        ];
    }

    // Where a session keeps the key of its device's row, which stays the same when the session's ID changes.
    // Only a shared session, and one that impersonation in an application started from, keep it.
    public static function deviceSessionKey(): string
    {
        return 'haztakki-auth.device_session';
    }

    public static function session(): ?SessionGuard
    {
        $guard = static::get();

        return $guard instanceof SessionGuard ? $guard : null;
    }
}
