<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Http\Controllers\Concerns\FindsUserByIdentifier;
use Haztakki\Auth\Http\Controllers\Concerns\RequiresValidSignature;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;

class ConfirmEmailChangeController
{
    use FindsUserByIdentifier;
    use RequiresValidSignature;

    public function __invoke(Request $request, string $user, ProfileService $profileService): RedirectResponse
    {
        $this->ensureValidSignature($request);

        $account = $this->findUser($user);

        if (CurrentGuard::user() === null) {
            return Redirect::guest(AuthConfig::route('login'));
        }

        $changed = $account->is(CurrentGuard::user()) && $profileService->confirmEmailChange($account, $request->string('email')->toString());

        return Redirect::to(AuthConfig::route('profile', [
            $changed ? 'email_changed' : 'email_change_failed' => 1,
        ]));
    }
}
