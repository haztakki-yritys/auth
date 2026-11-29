<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Str;
use Illuminate\Support\Timebox;
use Illuminate\Validation\ValidationException;

class SignInService
{
    public function __construct(
        protected SignInHistoryService $signInHistoryService,
        protected TwoFactorService $twoFactorService,
        protected OneTimeCodeService $oneTimeCodeService,
        protected ThrottleService $throttleService,
        protected DeviceSessionService $deviceSessionService,
    ) {}

    public function attemptPassword(string $email, string $password, bool $remember, Request $request): SignInResult
    {
        $throttleKey = $this->throttleKey($request, $email);

        $this->throttleService->hit('sign_in', $throttleKey, 'email');

        $user = $this->userForCredentials($email, $password);

        $this->throttleService->clear('sign_in', $throttleKey);

        return $this->beginSignIn($user, $remember, $request);
    }

    /**
     * Texts a sign-in code to the number when it belongs to a verified
     * account. It behaves the same either way, so it never tells which
     * numbers are registered.
     */
    public function sendPhoneCode(string $phone): void
    {
        $this->oneTimeCodeService->sendLogin($phone);
    }

    /**
     * Signs in the owner of a phone sign-in code. A code is only one factor,
     * so an account with two-factor authentication is challenged too.
     */
    public function attemptPhoneCode(string $phone, string $code, bool $remember, Request $request): SignInResult
    {
        $user = $this->phoneCodeOwner($phone, $code);

        if (! $user instanceof User) {
            throw ValidationException::withMessages([
                'code' => Lang::get('That code is incorrect or has expired.'),
            ]);
        }

        return $this->beginSignIn($user, $remember, $request);
    }

    /**
     * Signs the person in, or starts the two-factor challenge when the
     * account has it.
     */
    public function beginSignIn(User $user, bool $remember, Request $request): SignInResult
    {
        if ($this->twoFactorService->isEnabledFor($user)) {
            $this->startChallenge($user, $remember);

            return SignInResult::TwoFactorRequired;
        }

        $this->signIn($user, $remember, $request);

        return SignInResult::SignedIn;
    }

    /**
     * The challenge lasts for "two_factor.challenge_expire" minutes after
     * the first factor.
     */
    public function challengedUser(): ?User
    {
        $id = Session::get('login.id');

        if (! is_int($id) && ! is_string($id)) {
            return null;
        }

        if (! $this->challengeIsCurrent()) {
            $this->clearChallenge();

            return null;
        }

        return AuthConfig::userModel()::query()
            ->whereKey($id)
            ->first();
    }

    public function clearChallenge(): void
    {
        Session::forget([
            'login.id',
            'login.remember',
            'login.expires_at',
        ]);
    }

    public function completeChallenge(User $user, Request $request): void
    {
        $remember = $this->challengeRemembers();

        $this->clearChallenge();
        $this->signIn($user, $remember, $request);
    }

    public function signIn(User $user, bool $remember, Request $request): void
    {
        Auth::login($user, $remember);
        Session::regenerate();

        $this->deviceSessionService->start($user, $request);
        $this->signInHistoryService->record($user, $request);
    }

    public function signOut(): void
    {
        Auth::logout();
        Session::invalidate();
        Session::regenerateToken();
    }

    protected function throttleKey(Request $request, string $email): string
    {
        return Str::transliterate(AuthConfig::userModel()::normaliseEmail($email)) . '|' . $request->ip();
    }

    protected function phoneCodeOwner(string $phone, string $code): ?User
    {
        $record = $this->oneTimeCodeService->verify($phone, OneTimeCodePurpose::Login, $code);
        $user = $record instanceof OneTimeCode ? $record->user : null;

        return $user instanceof User && $this->stillOwnsPhone($user, $phone) ? $user : null;
    }

    protected function hasPassword(User $user, string $password): bool
    {
        return Auth::getProvider()->validateCredentials($user, [
            'password' => $password,
        ]);
    }

    protected function startChallenge(User $user, bool $remember): void
    {
        Session::put([
            'login.id' => $user->getKey(),
            'login.remember' => $remember,
            'login.expires_at' => Date::now()->addMinutes(AuthConfig::integer('two_factor.challenge_expire'))->getTimestamp(),
        ]);
    }

    protected function challengeRemembers(): bool
    {
        return Session::get('login.remember') === true;
    }

    /**
     * The number may have been removed or changed since the code was sent.
     */
    private function stillOwnsPhone(User $user, string $phone): bool
    {
        return $user->phone === $phone && $user->phone_verified_at !== null;
    }

    /**
     * A failed sign-in takes the timebox's full time, whether or not the
     * email address exists.
     */
    private function userForCredentials(string $email, string $password): User
    {
        $user = App::make(Timebox::class)->call(fn (Timebox $timebox): ?User => $this->validUser($timebox, $email, $password), AuthConfig::integer('sign_in.timebox'));

        if (! $user instanceof User) {
            throw ValidationException::withMessages([
                'email' => Lang::get('These credentials do not match our records.'),
            ]);
        }

        return $user;
    }

    private function validUser(Timebox $timebox, string $email, string $password): ?User
    {
        $user = AuthConfig::userModel()::query()
            ->where('email', AuthConfig::userModel()::normaliseEmail($email))
            ->first();

        if (! $user instanceof User) {
            $this->hashAgainstDummy($password);

            return null;
        }

        if (! $this->hasPassword($user, $password)) {
            return null;
        }

        $timebox->returnEarly();

        return $user;
    }

    /**
     * Spends the same hashing time as a real check, so an unknown email
     * address is not answered faster than a known one.
     */
    private function hashAgainstDummy(string $password): void
    {
        static $dummyHash = null;

        $dummyHash ??= Hash::make(Str::random(40));

        Hash::check($password, $dummyHash);
    }

    private function challengeIsCurrent(): bool
    {
        $expiresAt = Session::get('login.expires_at');

        return is_int($expiresAt) && $expiresAt > Date::now()->getTimestamp();
    }
}
