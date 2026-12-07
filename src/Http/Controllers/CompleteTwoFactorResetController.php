<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Http\Controllers\Concerns\FindsUserByIdentifier;
use Haztakki\Auth\Http\Controllers\Concerns\RequiresValidSignature;
use Haztakki\Auth\Services\TwoFactorResetService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;

class CompleteTwoFactorResetController
{
    use FindsUserByIdentifier;
    use RequiresValidSignature;

    public function __invoke(Request $request, string $user, TwoFactorResetService $twoFactorResetService): RedirectResponse
    {
        $this->ensureValidSignature($request);

        $completed = $twoFactorResetService->completeFromLink($this->findUser($user), $request->integer('requested'));

        return Redirect::to(AuthConfig::route('login', [
            $completed ? 'two_factor_reset_completed' : 'two_factor_reset_complete_failed' => 1,
        ]));
    }
}
