<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Contracts\ChallengeStore;
use Haztakki\Auth\Enums\ChallengeType;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\ImpersonationEnded;
use Haztakki\Auth\Events\ImpersonationStarted;
use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\NewDeviceToken;
use Haztakki\Auth\Support\PasswordFingerprint;
use Haztakki\Auth\Support\TokenKeys;
use Illuminate\Auth\SessionGuard;
use Illuminate\Http\Request as HttpRequest;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Session;
use Illuminate\Validation\ValidationException;
use LogicException;
use SensitiveParameter;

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

    // An application starts in two steps, as the one an administrator uses may not be the one they'll act in. The
    // first gives a handover, which works once and briefly, and the second gives the other application its token.
    /**
     * @param  list<string>|null  $abilities
     */
    public function prepareForClient(User $impersonator, User $user, ?array $abilities = null): string
    {
        $this->ensureEnabledForClients();

        $this->ensureNotImpersonating();

        $this->ensureNotSelf($impersonator, $user);

        $device = CurrentDevice::for($impersonator) ?? throw new LogicException('Impersonation starts from a device the administrator is signed in on.');

        App::make(DeviceTokenService::class)->ensureAbilitiesAreValid($abilities);

        // Keeps the browser's row with it if its session's ID changes, so signing out there still ends the impersonation.
        if ($device->hasSession()) {
            Session::put(CurrentGuard::deviceSessionKey(), $device->getKey());
        }

        return App::make(ChallengeStore::class)->start([
            'challenge' => ChallengeType::Impersonation->value,
            'id' => $user->getKey(),
            'device' => $device->getKey(),
            'password' => PasswordFingerprint::of($impersonator),
            'abilities' => $abilities === null ? null : json_encode($abilities),
        ], AuthConfig::integer('impersonation.handover_expiry_in_seconds'));
    }

    public function startForClient(#[SensitiveParameter] string $handover, Client $client, HttpRequest $request): NewDeviceToken
    {
        $this->ensureEnabledForClients();

        $challengeStore = App::make(ChallengeStore::class);

        $stored = $challengeStore->find($handover);

        if (($stored['challenge'] ?? null) !== ChallengeType::Impersonation->value) {
            throw $this->handoverExpired();
        }

        $device = AuthConfig::deviceSessionModel()::query()
            ->whereKey($stored['device'] ?? null)
            ->first();

        $user = AuthConfig::userModel()::query()
            ->whereKey($stored['id'] ?? null)
            ->first();

        $impersonator = $device?->user;

        if (! $user instanceof User || ! $device instanceof DeviceSession || ! $impersonator instanceof User || ! PasswordFingerprint::matches($impersonator, $stored['password'] ?? null)) {
            throw $this->handoverExpired();
        }

        $abilities = is_string($stored['abilities'] ?? null) ? json_decode($stored['abilities'], true) : null;

        $abilities = is_array($abilities) ? array_values(array_filter($abilities, is_string(...))) : null;

        $deviceTokenService = App::make(DeviceTokenService::class);

        // Before the handover is used up, so a refused application can put it right and try again.
        $deviceTokenService->ensureCanIssue($request, $client, $abilities);

        if (! $challengeStore->claim($handover)) {
            throw $this->handoverExpired();
        }

        $challengeStore->forget($handover);

        $newToken = $deviceTokenService->issueForImpersonation(
            $user,
            $device,
            $request,
            $client,
            $abilities,
            Date::now()->addMinutes(AuthConfig::integer('impersonation.expiry_in_minutes')),
        );

        ImpersonationStarted::dispatch($user, $impersonator);

        return $newToken;
    }

    public function stop(): ?User
    {
        if ($this->token() instanceof DeviceSession) {
            return $this->stopForClient();
        }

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
        if (! $this->isImpersonatingInSession()) {
            return false;
        }

        $impersonator = $this->sessionImpersonator();

        if ($impersonator instanceof User && $this->passwordUnchanged($impersonator)) {
            return false;
        }

        if ($impersonator instanceof User) {
            $this->announceEnd($impersonator);
        }

        CurrentGuard::signOutThisDevice();

        return true;
    }

    // The device an application's impersonation started from must still be the administrator's and signed in.
    /**
     * @internal
     */
    public function canContinue(DeviceSession $token): bool
    {
        $device = AuthConfig::deviceSessionModel()::query()
            ->whereKey($token->impersonator_device_id)
            ->where('user_id', $token->impersonator_id)
            ->first();

        return Feature::Impersonation->isEnabled()
            && $device instanceof DeviceSession
            && ! App::make(DeviceSessionService::class)->isExpired($device);
    }

    public function isImpersonating(): bool
    {
        return CurrentDevice::isToken() ? $this->token() instanceof DeviceSession : $this->isImpersonatingInSession();
    }

    public function impersonator(): ?User
    {
        return CurrentDevice::isToken() ? $this->token()?->impersonator : $this->sessionImpersonator();
    }

    protected function isImpersonatingInSession(): bool
    {
        return Session::has($this->sessionKey());
    }

    // The application's own token, when it was issued for impersonating.
    protected function token(): ?DeviceSession
    {
        $device = CurrentDevice::isToken() ? CurrentDevice::token() : null;

        return $device?->isImpersonation() === true ? $device : null;
    }

    // The administrator is still signed in where they started, so there's nobody to switch back to here.
    protected function stopForClient(): ?User
    {
        $impersonator = $this->impersonator();

        App::make(DeviceTokenService::class)->signOutCurrent();

        return $impersonator;
    }

    protected function sessionImpersonator(): ?User
    {
        if (! $this->isImpersonatingInSession()) {
            return null;
        }

        $id = Session::get($this->sessionKey());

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

    protected function ensureEnabledForClients(): void
    {
        Feature::Impersonation->ensureEnabled();

        Feature::ApiTokens->ensureEnabled();

        Feature::DeviceSessions->ensureEnabled();

        TokenKeys::current();
    }

    protected function handoverExpired(): ValidationException
    {
        return Errors::on('handover', 'haztakki-auth::impersonation.handover_expired');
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
