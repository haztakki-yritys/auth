<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Middleware;

use Closure;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\SignOutNoticeService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;
use Symfony\Component\HttpFoundation\Response;

class HandleRemoteSignOut
{
    public function __construct(
        protected SignOutNoticeService $signOutNoticeService,
        protected ImpersonationService $impersonationService,
        protected SignInService $signInService,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->hasSession()) {
            return $next($request);
        }

        if ($this->impersonationService->endIfAdminChanged()) {
            return Redirect::to(AuthConfig::route('login', [
                'signed_out' => SignOutReason::SignedOut->value,
            ]));
        }

        $signOut = $this->signOutNoticeService->forSession($request->session()->getId());

        if ($signOut === null) {
            return $next($request);
        }

        $this->signInService->signOutThisDevice();

        return Redirect::to(AuthConfig::route('login', $this->loginParameters($signOut)));
    }

    /**
     * @param  array{reason: SignOutReason, note: string|null}  $signOut
     * @return array<string, string>
     */
    protected function loginParameters(array $signOut): array
    {
        $parameters = [
            'signed_out' => $signOut['reason']->value,
        ];

        if ($signOut['note'] !== null) {
            $parameters['note'] = $this->signOutNoticeService->storeNote($signOut['note']);
        }

        return $parameters;
    }
}
