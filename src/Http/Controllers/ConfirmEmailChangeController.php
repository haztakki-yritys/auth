<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Http\Controllers\Concerns\FindsUserByIdentifier;
use Haztakki\Auth\Http\Controllers\Concerns\RequiresValidSignature;
use Haztakki\Auth\Http\Requests\ConfirmEmailChangeRequest;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\Redirect;

class ConfirmEmailChangeController
{
    use FindsUserByIdentifier;
    use RequiresValidSignature;

    // Laravel keeps a controller on its route, so services taken here, rather than in
    // the constructor, are resolved again for each request instead of being reused.
    public function __invoke(ConfirmEmailChangeRequest $request, string $user, ProfileService $profileService): RedirectResponse
    {
        $this->ensureValidSignature($request);

        $account = $this->findUser($user);

        $signedInUser = CurrentGuard::user();

        if ($signedInUser === null) {
            return Redirect::guest(AuthConfiguration::route('login'));
        }

        $changed = $profileService->confirmEmailChangeAs($signedInUser, $account, $request->email());

        return Redirect::to(AuthConfiguration::route('profile', [
            $changed ? 'email_changed' : 'email_change_failed' => 1,
        ]));
    }
}
