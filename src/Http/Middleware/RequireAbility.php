<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Middleware;

use Closure;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\TokenGuards;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Response as ResponseFactory;
use Symfony\Component\HttpFoundation\Response;

/**
 * Lets a token through only when it was issued for every ability named. A browser session has them all.
 */
class RequireAbility
{
    public static function using(string ...$abilities): string
    {
        return static::class.':'.implode(',', $abilities);
    }

    public function handle(Request $request, Closure $next, string ...$abilities): Response
    {
        // Read the token now, so the check holds even if this runs before the authentication middleware.
        $signedInByToken = false;

        foreach (TokenGuards::names() as $guard) {
            $signedInByToken = Auth::guard($guard)->user() !== null || $signedInByToken;
        }

        $device = CurrentDevice::token($request);

        if (! $device instanceof DeviceSession) {
            // A token let someone in but its device is unknown, so there's nothing to check its abilities against.
            if ($signedInByToken) {
                return $this->refuse($abilities[0] ?? '*');
            }

            return $next($request);
        }

        foreach ($abilities as $ability) {
            if (! $device->can($ability)) {
                return $this->refuse($ability);
            }
        }

        return $next($request);
    }

    protected function refuse(string $ability): Response
    {
        return ResponseFactory::json([
            'message' => Lang::get('This application isn\'t allowed to do that.'),
            'code' => 'missing_ability',
            'ability' => $ability,
        ], 403);
    }
}
