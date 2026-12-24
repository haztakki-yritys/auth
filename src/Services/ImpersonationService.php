<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfiguration;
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
    public function __construct(protected ConfirmationSessionService $confirmationSessionService) {}

    public function start(User $impersonator, User $user): void
    {
        Feature::Impersonation->ensureEnabled();

        $this->ensureNotWithToken();

        $this->ensureNotImpersonating();

        $this->ensureNotSelf($impersonator, $user);

        Session::put([
            $this->sessionKey() => $impersonator->getKey(),
            $this->passwordKey() => PasswordFingerprint::of($impersonator),
        ]);

        $this->switchTo($user);

        ImpersonationStarted::dispatch($user, $impersonator);
    }

    public function stop(): ?User
    {
        if (! $this->isImpersonating() || $this->endIfAdministratorChanged()) {
            return null;
        }

        $impersonator = $this->impersonator();

        if (! $impersonator instanceof User) {
            return null;
        }

        $this->announceEnd($impersonator);

        Session::forget([$this->sessionKey(), $this->passwordKey()]);

        $this->switchTo($impersonator);

        return $impersonator;
    }

    /**
     * @internal
     */
    public function endIfAdministratorChanged(): bool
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
        return Session::has($this->sessionKey());
    }

    public function impersonator(): ?User
    {
        if (! $this->isImpersonating()) {
            return null;
        }

        $id = Session::get($this->sessionKey());

        return is_int($id) || is_string($id)
            ? AuthConfiguration::userModel()::query()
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

        $this->confirmationSessionService->forget();

        Session::regenerateToken();

        $guard->setUser($user);
    }

    protected function passwordUnchanged(User $impersonator): bool
    {
        return PasswordFingerprint::matches($impersonator, Session::get($this->passwordKey()));
    }

    protected function guard(): SessionGuard
    {
        return CurrentGuard::session() ?? throw new LogicException('Impersonation needs a session guard.');
    }

    protected function ensureNotWithToken(): void
    {
        if (CurrentDevice::isToken()) {
            throw ImpersonationException::notWithTokens();
        }
    }

    protected function ensureNotImpersonating(): void
    {
        if ($this->isImpersonating()) {
            throw ImpersonationException::alreadyImpersonating();
        }
    }

    protected function ensureNotSelf(User $impersonator, User $user): void
    {
        if ($user->is($impersonator)) {
            throw ImpersonationException::cannotImpersonateSelf();
        }
    }

    protected function sessionKey(): string
    {
        return 'haztakki-auth.impersonator';
    }

    protected function passwordKey(): string
    {
        return 'haztakki-auth.impersonator_password';
    }
}
