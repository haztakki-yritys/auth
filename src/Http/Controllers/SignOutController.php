<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Services\SignInService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\Redirect;

class SignOutController
{
    // Laravel keeps a controller on its route, so services taken here, rather than in
    // the constructor, are resolved again for each request instead of being reused.
    public function __invoke(SignInService $signInService): RedirectResponse
    {
        $signInService->signOut();

        return Redirect::to(AuthConfiguration::route('login'));
    }
}
