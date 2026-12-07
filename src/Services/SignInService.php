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
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\EmailKey;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PasswordFingerprint;
use Haztakki\Auth\Support\RequestDetails;
use Illuminate\Auth\Events\Failed;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Str;
use Illuminate\Support\Timebox;
use Illuminate\Validation\ValidationException;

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
        $throttleKey = $this->throttleKey($request, $email);
        $accountKey = EmailKey::for($email);

        $this->throttleService->hit('sign_in', $throttleKey, 'email');
        $this->throttleService->hit('sign_in_account', $accountKey, 'email', $this->accountLockedMessage());

        $user = $this->userForCredentials($email, $password);

        $this->throttleService->clear('sign_in', $throttleKey);
        $this->throttleService->clear('sign_in_account', $accountKey);

        return $this->beginSignIn($user, $remember, $request, firstFactor: FirstFactor::Password);
    }

    public function sendPhoneCode(string $phone): void
    {
        $this->oneTimeCodeService->sendSmsSignInCode($phone);
    }

    public function attemptPhoneCode(string $phone, string $code, bool|string|null $remember, Request $request): SignInResult
    {
        Feature::Phone->ensureEnabled();

        $remember = $this->rememberService->resolve($remember);
        $user = $this->phoneCodeOwner($phone, $code);

        if (! $user instanceof User) {
            throw Errors::codeIncorrectOrExpired();
        }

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
        $user = $this->emailCodeOwner($email, $code);

        if (! $user instanceof User) {
            throw Errors::codeIncorrectOrExpired();
        }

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

        $this->signInWithoutChallenge($user, $remember, $request);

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
            Session::forget(static::SESSION_PREFIX . $key);
        }
    }

    public function signInWithoutChallenge(User $user, bool|string|null $remember, Request $request): void
    {
        $this->logIn($user, $remember);
        $this->recordSignIn($user, $request);
    }

    /**
     * @internal
     */
    public function signInNewAccount(User $user, bool|string|null $remember, Request $request): void
    {
        $this->logIn($user, $remember);
        $this->recordSignIn($user, $request, alert: false);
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
        $this->impersonationService->stop();

        Auth::logout();
        Session::invalidate();
        Session::regenerateToken();
    }

    public function signOutThisDevice(): void
    {
        CurrentGuard::signOutThisDevice();
    }

    protected function deviceChallengedUserOrFail(): User
    {
        return $this->deviceChallengedUser() ?? throw $this->challengeExpired();
    }

    protected function challengeExpired(): ValidationException
    {
        return Errors::on('code', 'This sign-in has expired. Please sign in again.');
    }

    protected function logIn(User $user, bool|string|null $remember): void
    {
        $remember = $this->rememberService->resolve($remember);

        $this->rememberService->choose($remember);

        Auth::login($user, $remember !== null);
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
        return 'Too many attempts. Please try again in :seconds seconds, or reset your password.';
    }

    protected function throttleKey(Request $request, string $email): string
    {
        return EmailKey::for($email) . '|' . RequestDetails::throttleAddress($request->ip());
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
        return Auth::getProvider()->validateCredentials($user, [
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
            static::SESSION_PREFIX . 'challenge' => $challenge->value,
            static::SESSION_PREFIX . 'first_factor' => $firstFactor->value,
            static::SESSION_PREFIX . 'id' => $user->getKey(),
            static::SESSION_PREFIX . 'password' => PasswordFingerprint::of($user),
            static::SESSION_PREFIX . 'remember' => $remember,
            static::SESSION_PREFIX . 'expires_at' => Date::now()->addMinutes(AuthConfig::integer('sign_in.challenge_expiry_in_minutes'))->getTimestamp(),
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
        return Session::get(static::SESSION_PREFIX . $key);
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
        return AuthConfig::string('sign_in.cache_prefix') . '.dummy-hash';
    }

    protected function challengeIsCurrent(): bool
    {
        $expiresAt = $this->session('expires_at');

        return is_int($expiresAt) && $expiresAt > Date::now()->getTimestamp();
    }
}
