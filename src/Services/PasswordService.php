<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Models\User;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Timebox;
use Illuminate\Validation\ValidationException;

class PasswordService
{
    public function __construct(
        protected AccountSecurityService $accountSecurityService,
        protected ThrottleService $throttleService,
        protected SignInService $signInService,
    ) {}

    /**
     * Other devices are signed out and the person gets an email.
     */
    public function change(User $user, string $password): void
    {
        $this->savePassword($user, $password);

        $this->accountSecurityService->passwordChanged($user, Session::getId(), SignOutReason::PasswordChanged);
    }

    /**
     * Returns the broker's status. Show the same message whatever it is, or
     * the form tells which email addresses have accounts.
     */
    public function sendResetLink(string $email, Request $request): string
    {
        $this->throttleService->hit('password_reset_links', (string) $request->ip(), 'email');

        return App::make(Timebox::class)->call(fn (): string => Password::sendResetLink([
            'email' => AuthConfig::userModel()::normaliseEmail($email),
        ]), AuthConfig::integer('sign_in.timebox'));
    }

    /**
     * Resets the password from an emailed link and signs the person
     * out everywhere else. A reset link only proves access to the
     * mailbox, so an account with two-factor authentication is
     * challenged before it is signed in here.
     *
     * @param  array{email: string, password: string, password_confirmation: string, token: string}  $credentials
     */
    public function reset(array $credentials, Request $request): SignInResult
    {
        $result = SignInResult::TwoFactorRequired;

        $credentials['email'] = AuthConfig::userModel()::normaliseEmail($credentials['email']);

        $status = Password::reset($credentials, function (User $user, string $password) use ($request, &$result): void {
            $result = $this->completeReset($user, $password, $request);
        });

        if ($status !== Password::PASSWORD_RESET) {
            throw ValidationException::withMessages([
                'email' => Lang::get($status),
            ]);
        }

        return $result;
    }

    protected function completeReset(User $user, string $password, Request $request): SignInResult
    {
        $this->savePassword($user, $password);

        Event::dispatch(new PasswordReset($user));

        $result = $this->signInService->beginSignIn($user, false, $request);
        $currentSessionId = $result === SignInResult::SignedIn ? Session::getId() : null;

        $this->accountSecurityService->passwordChanged($user, $currentSessionId, SignOutReason::PasswordReset);

        return $result;
    }

    protected function savePassword(User $user, string $password): void
    {
        $user->forceFill([
            'password' => $password,
        ])
            ->save();
    }
}
