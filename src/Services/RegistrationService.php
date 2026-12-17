<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\ClientSignIn;
use Illuminate\Auth\Events\Registered;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use SensitiveParameter;

class RegistrationService
{
    public function __construct(
        protected SignInService $signInService,
        protected RememberService $rememberService,
    ) {}

    /**
     * @param  array{name: string, email: string, password: string}  $input
     */
    public function register(#[SensitiveParameter] array $input, bool|string|null $remember, Request $request): User
    {
        $this->rememberService->resolve($remember);

        $user = AuthConfig::userModel()::query()
            ->getConnection()
            ->transaction(fn (): User => $this->createAccount($input));

        $this->signInService->signInNewAccount($user, $remember, $request);

        return $user;
    }

    /**
     * Registers from an application, which is signed in with a token.
     *
     * @param  array{name: string, email: string, password: string}  $input
     * @param  list<string>|null  $abilities
     */
    public function registerForClient(#[SensitiveParameter] array $input, Client $client, bool|string|null $remember, Request $request, ?array $abilities = null): ClientSignIn
    {
        $clientSignIn = $this->signInService->forClient($client, $abilities);
        $clientSignIn->ensureCanSignIn($request);

        $this->rememberService->resolve($remember);

        $user = AuthConfig::userModel()::query()
            ->getConnection()
            ->transaction(fn (): User => $this->createAccount($input));

        return $clientSignIn->signInWithoutChallenge($user, $remember, $request, alert: false);
    }

    /**
     * @param  array{name: string, email: string, password: string}  $input
     */
    protected function createAccount(#[SensitiveParameter] array $input): User
    {
        AuthConfig::userModel()::ensureEmailAvailable($input['email']);

        $user = AuthConfig::userModel()::query()
            ->create([
                'name' => $input['name'],
                'email' => $input['email'],
                'password' => $input['password'],
            ]);

        Event::dispatch(new Registered($user));

        return $user;
    }
}
