<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfiguration;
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

        $user = AuthConfiguration::userModel()::query()
            ->getConnection()
            ->transaction(fn (): User => $this->createAccount($input));

        $this->signInService->signInNewAccount($user, $remember, $request);

        return $user;
    }

    /**
     * @param  array{name: string, email: string, password: string}  $input
     * @param  list<string>|null  $abilities
     */
    public function registerForClient(#[SensitiveParameter] array $input, Client $client, bool|string|null $remember, Request $request, ?array $abilities = null): ClientSignIn
    {
        $clientSignIn = $this->signInService->forClient($client, $abilities);

        $clientSignIn->ensureCanSignIn($request);

        $this->rememberService->resolve($remember);

        $user = AuthConfiguration::userModel()::query()
            ->getConnection()
            ->transaction(fn (): User => $this->createAccount($input));

        return $clientSignIn->signInWithoutChallenge($user, $remember, $request, alert: false);
    }

    /**
     * @param  array{name: string, email: string, password: string}  $input
     */
    protected function createAccount(#[SensitiveParameter] array $input): User
    {
        AuthConfiguration::userModel()::ensureEmailAvailable($input['email']);

        $user = AuthConfiguration::userModel()::query()
            ->create([
                'name' => $input['name'],
                'email' => $input['email'],
                'password' => $input['password'],
            ]);

        Event::dispatch(new Registered($user));

        return $user;
    }
}
