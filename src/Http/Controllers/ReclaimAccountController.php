<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\ReclaimResult;
use Haztakki\Auth\Http\Controllers\Concerns\FindsUserByIdentifier;
use Haztakki\Auth\Http\Controllers\Concerns\RequiresValidSignature;
use Haztakki\Auth\Http\Requests\ReclaimAccountRequest;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\SignInRedirectService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\Redirect;

class ReclaimAccountController
{
    use FindsUserByIdentifier;
    use RequiresValidSignature;

    // Laravel keeps a controller on its route, so services taken here, rather than in
    // the constructor, are resolved again for each request instead of being reused.
    public function __invoke(ReclaimAccountRequest $request, string $user, ProfileService $profileService, SignInService $signInService, SignInRedirectService $signInRedirectService): RedirectResponse
    {
        $this->ensureValidSignature($request);

        $account = $this->findUser($user);

        $result = $profileService->reclaimAccount($account, $request->email());

        if ($result === ReclaimResult::AlreadyReclaimed) {
            return Redirect::to($signInRedirectService->home());
        }

        if (! $result->reclaimed()) {
            return Redirect::to(AuthConfiguration::route('login', [
                'account_reclaim_failed' => 1,
            ]));
        }

        if ($account->is(CurrentGuard::user())) {
            $signInService->signOut();
        }

        return Redirect::to(AuthConfiguration::route('password_request', array_filter([
            'account_reclaimed' => 1,
            'two_factor_kept' => $result === ReclaimResult::ReclaimedTwoFactorKept ? 1 : null,
            'two_factor_removed' => $result === ReclaimResult::ReclaimedTwoFactorRemoved ? 1 : null,
        ])));
    }
}
