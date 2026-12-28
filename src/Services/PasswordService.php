<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Closure;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\PasswordChanged;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\ClientSignIn;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PasswordFingerprint;
use Haztakki\Auth\Support\RequestDetails;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Verified;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Timebox;
use SensitiveParameter;

class PasswordService
{
    public function __construct(
        protected AccountSecurityService $accountSecurityService,
        protected ThrottleService $throttleService,
        protected SignInService $signInService,
        protected RememberService $rememberService,
    ) {}

    public function change(User $user, #[SensitiveParameter] string $password): void
    {
        $this->savePassword($user, $password);

        $this->accountSecurityService->passwordChanged($user, CurrentDevice::for($user), SignOutReason::PasswordChanged);

        PasswordChanged::dispatch($user);
    }

    public function sendResetLink(string $email, Request $request): void
    {
        $this->throttleService->hit('password_reset_links', RequestDetails::throttleAddress($request->ip()), 'email');

        App::make(Timebox::class)->call(fn (): string => Password::broker(AuthConfig::passwordBroker())->sendResetLink([
            'email' => AuthConfig::userModel()::normaliseEmail($email),
        ]), AuthConfig::integer('sign_in.timebox_in_microseconds'));
    }

    // For an administrator, so check who's asking first. It isn't held to a visitor's limit, only the password broker's
    // own wait between links, and returns the broker's status, which a form anyone can use must never show.
    public function sendResetLinkTo(User $user): string
    {
        // The broker looks the account up by address, so without one it would find somebody else's.
        if (! $user->hasEmail()) {
            return Password::INVALID_USER;
        }

        return Password::broker(AuthConfig::passwordBroker())->sendResetLink([
            'email' => $user->email,
        ]);
    }

    /**
     * @param  array{email: string, password: string, password_confirmation: string, token: string}  $credentials
     */
    public function reset(#[SensitiveParameter] array $credentials, bool|string|null $remember, Request $request): SignInResult
    {
        $this->rememberService->resolve($remember);

        $result = SignInResult::TwoFactorRequired;

        $this->resetPassword($credentials, $request, function (User $user) use ($request, $remember, &$result): void {
            $result = $this->signInService->beginSignIn($user, $remember, $request, FirstFactor::PasswordReset);
        });

        return $result;
    }

    /**
     * @param  array{email: string, password: string, password_confirmation: string, token: string}  $credentials
     * @param  list<string>|null  $abilities
     */
    public function resetForClient(#[SensitiveParameter] array $credentials, Client $client, bool|string|null $remember, Request $request, ?array $abilities = null): ClientSignIn
    {
        $clientSignIn = $this->signInService->forClient($client, $abilities);

        $clientSignIn->ensureCanSignIn($request);

        $this->rememberService->resolve($remember);

        $result = null;

        $this->resetPassword($credentials, $request, function (User $user) use ($clientSignIn, $request, $remember, &$result): void {
            $result = $clientSignIn->beginSignIn($user, $remember, $request, FirstFactor::PasswordReset);
        });

        return $result ?? throw Errors::on('email', Password::INVALID_TOKEN);
    }

    /**
     * @param  array{email: string, password: string, password_confirmation: string, token: string}  $credentials
     * @param  Closure(User): void  $signIn
     */
    protected function resetPassword(#[SensitiveParameter] array $credentials, Request $request, Closure $signIn): void
    {
        $credentials['email'] = AuthConfig::userModel()::normaliseEmail($credentials['email']);

        $this->throttleService->hit('password_resets', RequestDetails::throttleAddress($request->ip()), 'email');

        $status = Password::broker(AuthConfig::passwordBroker())->reset($credentials, function (User $user, string $password) use ($signIn): void {
            $this->completeReset($user, $password);

            // Every other device is signed out before signing in, so nothing that fails while signing in can leave them signed in.
            $this->accountSecurityService->passwordChanged($user, null, SignOutReason::PasswordReset);

            $signIn($user);
        });

        if ($status !== Password::PASSWORD_RESET) {
            // An unknown address is answered like a wrong token, so the form can't reveal who has an account.
            throw Errors::on('email', $status === Password::INVALID_USER ? Password::INVALID_TOKEN : $status);
        }
    }

    protected function completeReset(User $user, #[SensitiveParameter] string $password): void
    {
        $wasUnverified = ! $user->hasVerifiedEmail();

        $user->getConnection()->transaction(function () use ($user, $password, $wasUnverified): void {
            // The link was checked before the row was locked, so a change made since then voids it.
            if (! PasswordFingerprint::isUnchanged($user)) {
                throw Errors::on('email', Password::INVALID_TOKEN);
            }

            if ($wasUnverified) {
                $this->accountSecurityService->removeAddedSignInMethods($user);
            }

            $user->forceFill([
                'password' => $password,
                'password_reset_at' => Date::now(),
                'email_verified_at' => $user->email_verified_at ?? Date::now(),
            ])
                ->save();
        });

        Event::dispatch(new PasswordReset($user));

        if ($wasUnverified) {
            Event::dispatch(new Verified($user));
        }
    }

    protected function savePassword(User $user, #[SensitiveParameter] string $password): void
    {
        $user->getConnection()->transaction(function () use ($user, $password): void {
            if (! PasswordFingerprint::isUnchanged($user)) {
                throw Errors::accountChanged('password');
            }

            // With two-factor on, only a second factor shows that a reset by email was the owner's.
            $user->forceFill([
                'password' => $password,
                'password_reset_at' => $user->hasTwoFactorEnabled() ? $user->password_reset_at : null,
            ])
                ->save();
        });
    }
}
