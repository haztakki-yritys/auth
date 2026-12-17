<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\ImpersonationEnded;
use Haztakki\Auth\Events\ImpersonationStarted;
use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\PasswordFingerprint;
use Illuminate\Auth\SessionGuard;
use Illuminate\Support\Facades\Session;
use LogicException;

class ImpersonationService
{
    protected const string SESSION_KEY = 'haztakki-auth.impersonator';

    protected const string PASSWORD_KEY = 'haztakki-auth.impersonator_password';

    public function __construct(protected ConfirmationSession $confirmationSession) {}

    public function start(User $impersonator, User $user): void
    {
        Feature::Impersonation->ensureEnabled();

        if (CurrentDevice::isToken()) {
            throw ImpersonationException::notWithTokens();
        }

        if ($this->isImpersonating()) {
            throw ImpersonationException::alreadyImpersonating();
        }

        if ($impersonator->is($user)) {
            throw ImpersonationException::cannotImpersonateSelf();
        }

        Session::put([
            static::SESSION_KEY => $impersonator->getKey(),
            static::PASSWORD_KEY => PasswordFingerprint::of($impersonator),
        ]);

        $this->switchTo($user);

        ImpersonationStarted::dispatch($user, $impersonator);
    }

    public function stop(): ?User
    {
        if (! $this->isImpersonating() || $this->endIfAdminChanged()) {
            return null;
        }

        $impersonator = $this->impersonator();

        if (! $impersonator instanceof User) {
            return null;
        }

        $this->announceEnd($impersonator);

        Session::forget([static::SESSION_KEY, static::PASSWORD_KEY]);

        $this->switchTo($impersonator);

        return $impersonator;
    }

    /**
     * @internal
     */
    public function endIfAdminChanged(): bool
    {
        if (! $this->isImpersonating()) {
            return false;
        }

        $impersonator = $this->impersonator();

        if ($impersonator instanceof User && $this->passwordUnchanged($impersonator)) {
            return false;
        }

        if ($impersonator instanceof User) {
            $this->announceEnd($impersonator);
        }

        CurrentGuard::signOutThisDevice();

        return true;
    }

    public function isImpersonating(): bool
    {
        return Session::has(static::SESSION_KEY);
    }

    public function impersonator(): ?User
    {
        if (! $this->isImpersonating()) {
            return null;
        }

        $id = Session::get(static::SESSION_KEY);

        return is_int($id) || is_string($id)
            ? AuthConfig::userModel()::query()
                ->whereKey($id)
                ->first()
            : null;
    }

    protected function announceEnd(User $impersonator): void
    {
        $user = $this->guard()->user();

        if ($user instanceof User) {
            ImpersonationEnded::dispatch($user, $impersonator);
        }
    }

    protected function switchTo(User $user): void
    {
        $guard = $this->guard();

        Session::put($guard->getName(), $user->getAuthIdentifier());
        Session::forget('password_hash_'.CurrentGuard::name());
        $this->confirmationSession->forget();
        Session::regenerateToken();

        $guard->setUser($user);
    }

    protected function passwordUnchanged(User $impersonator): bool
    {
        return PasswordFingerprint::matches($impersonator, Session::get(static::PASSWORD_KEY));
    }

    protected function guard(): SessionGuard
    {
        return CurrentGuard::session() ?? throw new LogicException('Impersonation needs a session guard.');
    }
}
