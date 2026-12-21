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
 * The guard the package signs people in and out on, and reads them from.
 *
 * @internal
 */
class CurrentGuard
{
    /**
     * A token guard when the route's middleware chose one, so an application's token
     * is what counts. Otherwise the configured guard, or, with none, the default
     * guard as the route's middleware left it, like the one auth:admin sets.
     */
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

    /**
     * Ends the session's sign-in, with a new session ID and CSRF token. A shared
     * session keeps the default guard's part, and forgets only the package's.
     */
    public static function endSession(): void
    {
        static::clearSession();

        Session::regenerateToken();
    }

    /**
     * Empties the session under a new ID, or, when it's shared, forgets the package's part.
     */
    public static function clearSession(): void
    {
        if (! static::sharesSession()) {
            Session::invalidate();

            return;
        }

        Session::forget(static::sessionKeys());

        Session::regenerate(true);
    }

    /**
     * Whether the application's default guard keeps its own sign-in in the session
     * the configured guard uses, as a game's players do while staff use "web".
     */
    public static function sharesSession(): bool
    {
        $configured = AuthConfig::configuredGuard();

        $default = App::make(AppGuard::class)->name;

        return $configured !== null && $configured !== $default && Auth::guard($default) instanceof SessionGuard;
    }

    /**
     * What the package keeps in a session: the configured guard's sign-in, and its own data.
     *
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

    public static function session(): ?SessionGuard
    {
        $guard = static::get();

        return $guard instanceof SessionGuard ? $guard : null;
    }
}
