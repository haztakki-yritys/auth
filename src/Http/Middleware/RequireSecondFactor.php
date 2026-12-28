<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Middleware;

use Closure;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Facades\Response as ResponseFactory;
use InvalidArgumentException;
use Symfony\Component\HttpFoundation\Response;

class RequireSecondFactor
{
    public function __construct(protected IdentityConfirmationService $identityConfirmationService) {}

    public static function using(bool $requiresTwoFactor = false, bool $allowsTrustedDevice = true): string
    {
        $options = [
            ...$requiresTwoFactor ? [static::requiresTwoFactorOption()] : [],
            ...$allowsTrustedDevice ? [] : [static::refusesTrustedDeviceOption()],
        ];

        return $options === [] ? static::class : static::class.':'.implode(',', $options);
    }

    public function handle(Request $request, Closure $next, string ...$options): Response
    {
        $this->ensureKnown($options);

        $requiresTwoFactor = in_array(static::requiresTwoFactorOption(), $options, true);

        $allowsTrustedDevice = ! in_array(static::refusesTrustedDeviceOption(), $options, true);

        $user = CurrentGuard::user();

        if (! $user instanceof User) {
            // Nobody's two-factor can be checked, such as when this runs before the authentication middleware.
            if ($requiresTwoFactor) {
                throw new AuthenticationException;
            }

            return $next($request);
        }

        if ($requiresTwoFactor && ! $user->hasTwoFactorEnabled()) {
            return $this->askToTurnOnTwoFactor($request);
        }

        $needsSecondFactor = $this->identityConfirmationService->needsSecondFactor($user, $allowsTrustedDevice);

        $confirmed = $needsSecondFactor
            ? $this->identityConfirmationService->isConfirmedWithSecondFactor($user, $allowsTrustedDevice)
            : $this->identityConfirmationService->isConfirmed($user);

        if ($confirmed) {
            return $next($request);
        }

        if ($this->answersWithJson($request)) {
            return ResponseFactory::json([
                'message' => Lang::get('haztakki-auth::identity_confirmation.required'),
                'code' => 'identity_confirmation_required',
                'method' => $needsSecondFactor ? 'second_factor' : 'password',
            ], 423);
        }

        return Redirect::guest(AuthConfig::route($needsSecondFactor ? 'identity_confirm' : 'password_confirm'));
    }

    protected static function requiresTwoFactorOption(): string
    {
        return 'requires_two_factor';
    }

    protected static function refusesTrustedDeviceOption(): string
    {
        return 'refuses_trusted_device';
    }

    protected function askToTurnOnTwoFactor(Request $request): Response
    {
        if ($this->answersWithJson($request)) {
            return ResponseFactory::json([
                'message' => Lang::get('haztakki-auth::two_factor.needed'),
                'code' => 'two_factor_needed',
            ], 403);
        }

        return Redirect::guest(AuthConfig::route('security'));
    }

    // An application can't follow a redirect to a page, so it always gets JSON.
    protected function answersWithJson(Request $request): bool
    {
        return $request->expectsJson() || CurrentDevice::isToken($request);
    }

    // A misspelt option would otherwise leave the route less protected than it looks.
    /**
     * @param  array<array-key, string>  $options
     */
    protected function ensureKnown(array $options): void
    {
        $unknown = array_diff($options, [static::requiresTwoFactorOption(), static::refusesTrustedDeviceOption()]);

        if ($unknown !== []) {
            throw new InvalidArgumentException(sprintf('RequireSecondFactor has no option [%s]. Use RequireSecondFactor::using().', implode(', ', $unknown)));
        }
    }
}
