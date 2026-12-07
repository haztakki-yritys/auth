<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Illuminate\Auth\Events\Registered;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;

class RegistrationService
{
    public function __construct(
        protected SignInService $signInService,
        protected RememberService $rememberService,
    ) {}

    /**
     * @param  array{name: string, email: string, password: string}  $input
     */
    public function register(array $input, bool|string|null $remember, Request $request): User
    {
        $this->rememberService->resolve($remember);

        $user = AuthConfig::userModel()::query()->getConnection()->transaction(fn (): User => $this->createAccount($input));

        $this->signInService->signInNewAccount($user, $remember, $request);

        return $user;
    }

    /**
     * @param  array{name: string, email: string, password: string}  $input
     */
    protected function createAccount(array $input): User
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
