<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Http\Controllers\Concerns\FindsUserByIdentifier;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\ProfileService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Exceptions\InvalidSignatureException;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Redirect;

/**
 * Applies an email change from the signed link sent to the current address. It
 * only applies in the account's own signed-in browser: a guest is sent to sign
 * in first, so a mail scanner opening the link changes nothing. The route
 * takes the user's identifier as {user}. The signature is checked here
 * too, so a route without the "signed" middleware is still safe.
 */
class ConfirmEmailChangeController
{
    use FindsUserByIdentifier;

    public function __invoke(Request $request, string $user, ProfileService $profileService): RedirectResponse
    {
        if (! $request->hasValidSignature()) {
            throw new InvalidSignatureException;
        }

        $account = $this->findUser($user);

        if (! Auth::check()) {
            return Redirect::guest(AuthConfig::route('login'));
        }

        $changed = $account->is(Auth::user()) && $profileService->confirmEmail($account, $request->string('email')->toString());

        return Redirect::to(AuthConfig::route('profile', [
            $changed ? 'email_changed' : 'email_change_failed' => 1,
        ]));
    }
}
