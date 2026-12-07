<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\PasswordChanged;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\RequestDetails;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Verified;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Timebox;

class PasswordService
{
    public function __construct(
        protected AccountSecurityService $accountSecurityService,
        protected ThrottleService $throttleService,
        protected SignInService $signInService,
        protected RememberService $rememberService,
    ) {}

    public function change(User $user, string $password): void
    {
        $this->savePassword($user, $password);

        $this->accountSecurityService->passwordChanged($user, Session::getId(), SignOutReason::PasswordChanged);

        PasswordChanged::dispatch($user);
    }

    public function sendResetLink(string $email, Request $request): void
    {
        $this->throttleService->hit('password_reset_links', RequestDetails::throttleAddress($request->ip()), 'email');

        App::make(Timebox::class)->call(fn (): string => Password::sendResetLink([
            'email' => AuthConfig::userModel()::normaliseEmail($email),
        ]), AuthConfig::integer('sign_in.timebox_in_microseconds'));
    }

    /**
     * @param  array{email: string, password: string, password_confirmation: string, token: string}  $credentials
     */
    public function reset(array $credentials, bool|string|null $remember, Request $request): SignInResult
    {
        $this->rememberService->resolve($remember);

        $result = SignInResult::TwoFactorRequired;

        $credentials['email'] = AuthConfig::userModel()::normaliseEmail($credentials['email']);

        $this->throttleService->hit('password_resets', RequestDetails::throttleAddress($request->ip()), 'email');

        $status = Password::reset($credentials, function (User $user, string $password) use ($request, $remember, &$result): void {
            $result = $this->completeReset($user, $password, $request, $remember);
        });

        if ($status !== Password::PASSWORD_RESET) {
            // An unknown address is answered like a wrong token, so the form can't reveal who has an account.
            throw Errors::on('email', $status === Password::INVALID_USER ? Password::INVALID_TOKEN : $status);
        }

        return $result;
    }

    protected function completeReset(User $user, string $password, Request $request, bool|string|null $remember): SignInResult
    {
        $wasUnverified = ! $user->hasVerifiedEmail();

        if ($wasUnverified) {
            $this->accountSecurityService->removeAddedSignInMethods($user);
        }

        $user->forceFill([
            'password' => $password,
            'password_reset_at' => Date::now(),
            'email_verified_at' => $user->email_verified_at ?? Date::now(),
        ])
            ->save();

        Event::dispatch(new PasswordReset($user));

        if ($wasUnverified) {
            Event::dispatch(new Verified($user));
        }

        $result = $this->signInService->beginSignIn($user, $remember, $request, FirstFactor::PasswordReset);
        $currentSessionId = $result === SignInResult::SignedIn ? Session::getId() : null;

        $this->accountSecurityService->passwordChanged($user, $currentSessionId, SignOutReason::PasswordReset);

        return $result;
    }

    protected function savePassword(User $user, string $password): void
    {
        $user->forceFill([
            'password' => $password,
            'password_reset_at' => null,
        ])
            ->save();
    }
}
