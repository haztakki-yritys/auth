<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Services\SignInService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\Redirect;

class SignOutController
{
    public function __invoke(SignInService $signInService): RedirectResponse
    {
        $signInService->signOut();

        return Redirect::to(AuthConfig::route('login'));
    }
}
