<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Illuminate\Auth\Events\Registered;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Session;

class RegistrationService
{
    public function __construct(
        protected SignInHistoryService $signInHistoryService,
        protected DeviceSessionService $deviceSessionService,
    ) {}

    /**
     * Creates the account and signs it in. Laravel's Registered event fires
     * inside the transaction, so a listener that sets up the rest of the
     * account fails or succeeds with it. Laravel's own listener sends
     * the verification email.
     *
     * @param  array{name: string, email: string, password: string}  $input
     */
    public function register(array $input, Request $request): User
    {
        $user = DB::transaction(fn (): User => $this->createAccount($input));

        $this->signIn($user, $request);

        return $user;
    }

    /**
     * @param  array{name: string, email: string, password: string}  $input
     */
    protected function createAccount(array $input): User
    {
        $user = AuthConfig::userModel()::query()
            ->create([
                'name' => $input['name'],
                'email' => $input['email'],
                'password' => $input['password'],
            ]);

        Event::dispatch(new Registered($user));

        return $user;
    }

    /**
     * The device is remembered without an alert, since the person has only
     * just created the account on it.
     */
    protected function signIn(User $user, Request $request): void
    {
        Auth::login($user);
        Session::regenerate();

        $this->deviceSessionService->start($user, $request);
        $this->signInHistoryService->record($user, $request, alert: false);
    }
}
