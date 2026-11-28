<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Http\Controllers\Concerns\FindsUserByIdentifier;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\SignInService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Exceptions\InvalidSignatureException;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Redirect;

/**
 * Undoes an email change from the signed link sent to the old address. Route
 * it as POST, with a GET page at the same URL showing a button, so a mail
 * scanner opening the link changes nothing. The route takes the user's
 * identifier as {user}, and the signature is checked here.
 */
class UndoEmailChangeController
{
    use FindsUserByIdentifier;

    public function __invoke(Request $request, string $user, ProfileService $profileService, SignInService $signInService): RedirectResponse
    {
        if (! $request->hasValidSignature()) {
            throw new InvalidSignatureException;
        }

        $account = $this->findUser($user);

        if (! $profileService->undoEmailChange($account, $request->string('from')->toString(), $request->string('to')->toString())) {
            return Redirect::to(AuthConfig::route('login', [
                'email_change_undo_failed' => 1,
            ]));
        }

        if ($account->is(Auth::user())) {
            $signInService->signOut();
        }

        return Redirect::to(AuthConfig::route('password_request', [
            'email_change_undone' => 1,
        ]));
    }
}
