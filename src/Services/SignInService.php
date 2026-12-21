<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\ChallengeType;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Events\TwoFactorChallengeFailed;
use Haztakki\Auth\Exceptions\CodeRecentlySentException;
use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Guards\TokenGuard;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\EmailKey;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PasswordFingerprint;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\TokenGuards;
use Illuminate\Auth\Events\Failed;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Str;
use Illuminate\Support\Timebox;
use Illuminate\Validation\ValidationException;
use SensitiveParameter;
use Throwable;

class SignInService
{
    protected const string SESSION_PREFIX = 'haztakki-auth.sign_in.';

    public function __construct(
        protected SignInHistoryService $signInHistoryService,
        protected TwoFactorService $twoFactorService,
        protected OneTimeCodeService $oneTimeCodeService,
        protected ThrottleService $throttleService,
        protected DeviceSessionService $deviceSessionService,
        protected RememberService $rememberService,
        protected TrustedDeviceService $trustedDeviceService,
        protected ImpersonationService $impersonationService,
    ) {}

    public function attemptPassword(string $email, string $password, bool|string|null $remember, Request $request): SignInResult
    {
        $remember = $this->rememberService->resolve($remember);

        $user = $this->passwordOwner($email, $password, $request);

        return $this->beginSignIn($user, $remember, $request, firstFactor: FirstFactor::Password);
    }

    /**
     * Signs in an application instead of this browser, so it gets a token rather than a session.
     *
     * @param  list<string>|null  $abilities  what the application's token may do, or null for tokens.abilities
     */
    public function forClient(Client $client, ?array $abilities = null): ClientSignInService
    {
        Feature::ApiTokens->ensureEnabled();
        Feature::DeviceSessions->ensureEnabled();

        if ($this->impersonationService->isImpersonating()) {
            throw ImpersonationException::notWithTokens();
        }

        return App::make(ClientSignInService::class, ['client' => $client, 'abilities' => $abilities]);
    }

    /**
     * @internal
     */
    public function passwordOwner(string $email, #[SensitiveParameter] string $password, Request $request): User
    {
        $throttleKey = $this->throttleKey($request, $email);
        $accountKey = EmailKey::for($email);

        $this->throttleService->hit('sign_in', $throttleKey, 'email');
        $this->throttleService->hit('sign_in_account', $accountKey, 'email', $this->accountLockedMessage());

        $user = $this->userForCredentials($email, $password);

        $this->throttleService->clear('sign_in', $throttleKey);
        $this->throttleService->clear('sign_in_account', $accountKey);

        return $user;
    }

    /**
     * @internal
     */
    public function phoneCodeOwnerOrFail(string $phone, #[SensitiveParameter] string $code): User
    {
        Feature::Phone->ensureEnabled();

        return $this->phoneCodeOwner($phone, $code) ?? throw Errors::codeIncorrectOrExpired();
    }

    /**
     * @internal
     */
    public function emailCodeOwnerOrFail(string $email, #[SensitiveParameter] string $code): User
    {
        Feature::EmailSignIn->ensureEnabled();

        return $this->emailCodeOwner($email, $code) ?? throw Errors::codeIncorrectOrExpired();
    }

    public function sendPhoneCode(string $phone): void
    {
        $this->oneTimeCodeService->sendSmsSignInCode($phone);
    }

    public function attemptPhoneCode(string $phone, string $code, bool|string|null $remember, Request $request): SignInResult
    {
        Feature::Phone->ensureEnabled();

        $remember = $this->rememberService->resolve($remember);
        $user = $this->phoneCodeOwnerOrFail($phone, $code);

        return $this->beginSignIn($user, $remember, $request, firstFactor: FirstFactor::SmsCode);
    }

    public function sendEmailCode(string $email): void
    {
        $this->oneTimeCodeService->sendEmailSignInCode($email);
    }

    public function attemptEmailCode(string $email, string $code, bool|string|null $remember, Request $request): SignInResult
    {
        Feature::EmailSignIn->ensureEnabled();

        $remember = $this->rememberService->resolve($remember);
        $user = $this->emailCodeOwnerOrFail($email, $code);

        return $this->beginSignIn($user, $remember, $request, FirstFactor::EmailCode);
    }

    public function beginSignIn(User $user, bool|string|null $remember, Request $request, FirstFactor $firstFactor = FirstFactor::Custom): SignInResult
    {
        $remember = $this->rememberService->resolve($remember);

        if ($this->twoFactorService->isEnabledFor($user) && ! $this->trustedDeviceService->isTrusted($user, $request)) {
            $this->startChallenge($user, $remember, ChallengeType::TwoFactor, $firstFactor);

            return SignInResult::TwoFactorRequired;
        }

        if (! $firstFactor->provesMailbox() && $this->needsDeviceVerification($user, $request)) {
            return $this->challengeDevice($user, $remember, $firstFactor);
        }

        $this->signInUnchanged($user, $remember, $request, errorKey: $this->firstFactorErrorKey($firstFactor));

        return SignInResult::SignedIn;
    }

    public function completeTwoFactorChallenge(string $code, Request $request, bool $trustDevice = false): void
    {
        $user = $this->twoFactorChallengedUserOrFail();

        if (! $this->twoFactorService->verifyCodeOrRecoveryCode($user, $code)) {
            TwoFactorChallengeFailed::dispatch($user);

            throw Errors::codeIncorrect();
        }

        $this->finishChallenge($user, $request);

        if ($trustDevice && Feature::TrustedDevices->isEnabled()) {
            $this->trustedDeviceService->trust($user);
        }
    }

    public function completeDeviceVerification(string $code, Request $request): void
    {
        $user = $this->deviceChallengedUserOrFail();

        if ($this->oneTimeCodeService->verifyEmail($user->email, OneTimeCodePurpose::NewDevice, $code, $user) === null) {
            throw Errors::codeIncorrectOrExpired();
        }

        $this->finishChallenge($user, $request);
    }

    public function resendDeviceVerification(): void
    {
        $user = $this->deviceChallengedUserOrFail();

        $this->oneTimeCodeService->sendNewDeviceCode($user);
    }

    public function twoFactorChallengedUser(): ?User
    {
        return $this->session('challenge') === ChallengeType::TwoFactor->value ? $this->pendingUser() : null;
    }

    /**
     * @internal
     */
    public function twoFactorChallengedUserOrFail(): User
    {
        return $this->twoFactorChallengedUser() ?? throw $this->challengeExpired();
    }

    public function deviceChallengedUser(): ?User
    {
        return $this->session('challenge') === ChallengeType::Device->value ? $this->pendingUser() : null;
    }

    public function challengeFirstFactor(): ?FirstFactor
    {
        $firstFactor = $this->session('first_factor');

        return is_string($firstFactor) ? FirstFactor::tryFrom($firstFactor) : null;
    }

    public function clearChallenge(): void
    {
        foreach (['id', 'remember', 'expires_at', 'challenge', 'first_factor', 'password'] as $key) {
            Session::forget(static::SESSION_PREFIX.$key);
        }
    }

    public function signInWithoutChallenge(User $user, bool|string|null $remember, Request $request): void
    {
        $this->signInUnchanged($user, $remember, $request);
    }

    /**
     * @internal
     */
    public function signInNewAccount(User $user, bool|string|null $remember, Request $request): void
    {
        $this->signInUnchanged($user, $remember, $request, alert: false, errorKey: 'email');
    }

    /**
     * @internal
     */
    public function recordSignIn(User $user, Request $request, bool $alert = true): void
    {
        $this->deviceSessionService->start($user, $request);
        $this->signInHistoryService->record($user, $request, $alert);
    }

    public function signOut(): void
    {
        if ($this->signOutToken()) {
            return;
        }

        $this->impersonationService->stop();

        CurrentGuard::signOut();

        CurrentGuard::endSession();
    }

    public function signOutThisDevice(): void
    {
        if ($this->signOutToken()) {
            return;
        }

        CurrentGuard::signOutThisDevice();
    }

    /**
     * An application signing out ends its token. There is no session to invalidate.
     */
    protected function signOutToken(): bool
    {
        // A request can carry a session cookie and a token. It's the guard the route used that decides which is signed out.
        if (! CurrentDevice::isToken() || ! $this->routeUsesTokenGuard()) {
            return false;
        }

        App::make(DeviceTokenService::class)->signOutCurrent();

        foreach (TokenGuards::names() as $guard) {
            $tokenGuard = Auth::guard($guard);

            if ($tokenGuard instanceof TokenGuard) {
                $tokenGuard->signedOut();
            }
        }

        return true;
    }

    protected function routeUsesTokenGuard(): bool
    {
        return in_array(Auth::getDefaultDriver(), TokenGuards::names(), true);
    }

    protected function deviceChallengedUserOrFail(): User
    {
        return $this->deviceChallengedUser() ?? throw $this->challengeExpired();
    }

    protected function challengeExpired(string $key = 'code'): ValidationException
    {
        return Errors::on($key, 'This sign-in has expired. Please sign in again.');
    }

    /**
     * The field a form shows the first factor's errors under, so an expired sign-in is shown there.
     */
    protected function firstFactorErrorKey(FirstFactor $firstFactor): string
    {
        return in_array($firstFactor, [FirstFactor::SmsCode, FirstFactor::EmailCode], true) ? 'code' : 'email';
    }

    /**
     * Signs in only if the password is still the one checked, so a reset in another request since then ends
     * this sign-in. A sign-in that fails part-way is undone, so nobody is left signed in without a record.
     */
    protected function signInUnchanged(User $user, bool|string|null $remember, Request $request, bool $alert = true, string $errorKey = 'code'): void
    {
        $fingerprint = PasswordFingerprint::of($user);
        $queued = $this->queuedCookieNames();
        $signedIn = false;

        // Looked up now, as the lookup may call another server, and the account stays locked until the sign-in is saved.
        App::make(CountryService::class)->countryCode(RequestDetails::ip($request->ip()));

        try {
            $user->getConnection()->transaction(function () use ($user, $remember, $request, $alert, $fingerprint, $errorKey, &$signedIn): void {
                $current = $user->newQuery()
                    ->whereKey($user->getKey())
                    ->lockForUpdate()
                    ->first();

                if (! $current instanceof User || ! PasswordFingerprint::matches($current, $fingerprint)) {
                    $this->clearChallenge();

                    throw $this->challengeExpired($errorKey);
                }

                $this->logIn($user, $remember);

                $signedIn = true;

                $this->recordSignIn($user, $request, $alert);
            });
        } catch (Throwable $exception) {
            if ($signedIn) {
                $this->undoSignIn($queued);
            }

            throw $exception;
        }
    }

    /**
     * @return list<string>
     */
    protected function queuedCookieNames(): array
    {
        return array_values(array_map(fn ($cookie): string => $cookie->getName(), Cookie::getQueuedCookies()));
    }

    /**
     * Signs this browser back out after a sign-in that
     * failed part-way. Only this session ends, so the
     * person's other devices stay signed in, and the
     * cookies the sign-in queued are never sent.
     *
     * @param  list<string>  $keep
     */
    protected function undoSignIn(array $keep): void
    {
        foreach ($this->queuedCookieNames() as $name) {
            if (! in_array($name, $keep, true)) {
                Cookie::unqueue($name);
            }
        }

        // Forgotten quietly, as firing a sign-out would log one for a sign-in that was never saved.
        CurrentGuard::session()?->forgetUser();

        CurrentGuard::clearSession();
    }

    protected function logIn(User $user, bool|string|null $remember): void
    {
        $remember = $this->rememberService->resolve($remember);

        $this->rememberService->choose($remember);

        CurrentGuard::signIn($user, $remember !== null);
        Session::regenerate();
    }

    protected function finishChallenge(User $user, Request $request): void
    {
        $remember = $this->challengeRemembers();

        $this->clearChallenge();
        $this->signInWithoutChallenge($user, $remember, $request);
    }

    protected function needsDeviceVerification(User $user, Request $request): bool
    {
        return Feature::NewDeviceVerification->isEnabled()
            && ! $this->signInHistoryService->isRecognised($user, $request);
    }

    protected function sendDeviceCode(User $user): void
    {
        try {
            $this->oneTimeCodeService->sendNewDeviceCode($user);
        } catch (CodeRecentlySentException) {
        }
    }

    protected function pendingUser(): ?User
    {
        $id = $this->session('id');

        if (! is_int($id) && ! is_string($id)) {
            return null;
        }

        if (! $this->challengeIsCurrent()) {
            $this->clearChallenge();

            return null;
        }

        $user = AuthConfig::userModel()::query()
            ->whereKey($id)
            ->first();

        if (! $user instanceof User || ! PasswordFingerprint::matches($user, $this->session('password'))) {
            $this->clearChallenge();

            return null;
        }

        return $user;
    }

    protected function accountLockedMessage(): string
    {
        return 'Too many attempts. Please try again in :count second, or reset your password.|Too many attempts. Please try again in :count seconds, or reset your password.';
    }

    protected function throttleKey(Request $request, string $email): string
    {
        return EmailKey::for($email).'|'.RequestDetails::throttleAddress($request->ip());
    }

    protected function phoneCodeOwner(string $phone, string $code): ?User
    {
        $record = $this->oneTimeCodeService->verifySms($phone, OneTimeCodePurpose::SmsSignIn, $code);
        $user = $record instanceof OneTimeCode ? $record->user : null;

        return $user instanceof User && $user->ownsVerifiedPhone($phone) ? $user : null;
    }

    protected function emailCodeOwner(string $email, string $code): ?User
    {
        $record = $this->oneTimeCodeService->verifyEmail($email, OneTimeCodePurpose::EmailSignIn, $code);
        $user = $record instanceof OneTimeCode ? $record->user : null;

        return $user instanceof User && $user->email === AuthConfig::userModel()::normaliseEmail($email) && $user->hasVerifiedEmail() ? $user : null;
    }

    protected function hasPassword(User $user, string $password): bool
    {
        return CurrentGuard::provider()->validateCredentials($user, [
            'password' => $password,
        ]);
    }

    protected function challengeDevice(User $user, bool|string|null $remember, FirstFactor $firstFactor): SignInResult
    {
        $this->startChallenge($user, $remember, ChallengeType::Device, $firstFactor);
        $this->sendDeviceCode($user);

        return SignInResult::DeviceVerificationRequired;
    }

    protected function startChallenge(User $user, bool|string|null $remember, ChallengeType $challenge, FirstFactor $firstFactor): void
    {
        $this->clearChallenge();

        Session::put([
            static::SESSION_PREFIX.'challenge' => $challenge->value,
            static::SESSION_PREFIX.'first_factor' => $firstFactor->value,
            static::SESSION_PREFIX.'id' => $user->getKey(),
            static::SESSION_PREFIX.'password' => PasswordFingerprint::of($user),
            static::SESSION_PREFIX.'remember' => $remember,
            static::SESSION_PREFIX.'expires_at' => Date::now()
                ->addMinutes(AuthConfig::integer('sign_in.challenge_expiry_in_minutes'))
                ->getTimestamp(),
        ]);
    }

    protected function challengeRemembers(): bool|string|null
    {
        $remember = $this->session('remember');

        if (is_string($remember) && ! RememberService::isChoice($remember)) {
            return true;
        }

        return is_string($remember) ? $remember : null;
    }

    protected function session(string $key): mixed
    {
        return Session::get(static::SESSION_PREFIX.$key);
    }

    protected function userForCredentials(string $email, string $password): User
    {
        $user = App::make(Timebox::class)->call(fn (Timebox $timebox): ?User => $this->validUser($timebox, $email, $password), AuthConfig::integer('sign_in.timebox_in_microseconds'));

        if (! $user instanceof User) {
            throw Errors::on('email', 'These credentials do not match our records.');
        }

        return $user;
    }

    protected function validUser(Timebox $timebox, string $email, string $password): ?User
    {
        $user = AuthConfig::userModel()::findByEmail($email);

        if (! $user instanceof User) {
            $this->hashAgainstDummy($password);

            return null;
        }

        if (! $this->hasPassword($user, $password)) {
            Event::dispatch(new Failed(CurrentGuard::name(), $user, [
                'email' => $user->email,
            ]));

            return null;
        }

        $timebox->returnEarly();

        return $user;
    }

    protected function hashAgainstDummy(string $password): void
    {
        $dummyHash = Cache::get($this->dummyHashKey());

        if (! is_string($dummyHash) || Hash::needsRehash($dummyHash)) {
            $dummyHash = Hash::make(Str::random(40));

            Cache::forever($this->dummyHashKey(), $dummyHash);
        }

        Hash::check($password, $dummyHash);
    }

    protected function dummyHashKey(): string
    {
        return AuthConfig::string('sign_in.cache_prefix').'.dummy-hash';
    }

    protected function challengeIsCurrent(): bool
    {
        $expiresAt = $this->session('expires_at');

        return is_int($expiresAt) && $expiresAt > Date::now()->getTimestamp();
    }
}
