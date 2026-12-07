<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\DeviceTrusted;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Strings;
use Haztakki\Auth\Support\UserCookie;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Request as RequestFacade;
use Illuminate\Support\Str;

class TrustedDeviceService
{
    public function __construct(
        protected ImpersonationService $impersonationService,
    ) {}

    public function trust(User $user): void
    {
        Feature::TrustedDevices->ensureEnabled();

        $days = AuthConfig::integer('trusted_devices.trust_duration_in_days');

        $this->queueCookie($user, Date::now()->addDays($days)->getTimestamp());

        DeviceTrusted::dispatch($user, $days);
    }

    public function isTrusted(User $user, Request $request): bool
    {
        return Feature::TrustedDevices->isEnabled() && $this->trustedUntil($user, $request) !== null;
    }

    /**
     * @internal
     */
    public function forgetOtherDevices(User $user): void
    {
        $until = $this->impersonationService->isImpersonating() ? null : $this->trustedUntil($user, RequestFacade::instance());

        if (! $this->clearToken($user)) {
            return;
        }

        if ($until !== null) {
            $this->queueCookie($user, $until);
        }
    }

    public function forgetAllDevices(User $user): void
    {
        if ($this->clearToken($user)) {
            UserCookie::forget($this->cookieName());
        }
    }

    protected function clearToken(User $user): bool
    {
        if (! Feature::TrustedDevices->isEnabled() && $user->trusted_devices_token === null) {
            return false;
        }

        $user->forceFill([
            'trusted_devices_token' => null,
        ])
            ->save();

        return true;
    }

    protected function queueCookie(User $user, int $until): void
    {
        UserCookie::queue($this->cookieName(), $user, $until, [
            'signature' => $this->signature($user, $until, $this->token($user)),
        ]);
    }

    protected function trustedUntil(User $user, Request $request): ?int
    {
        $token = $user->trusted_devices_token;
        $value = UserCookie::read($request, $this->cookieName(), $user);

        if (Strings::filled($token) === null || ! is_int($value['until'] ?? null) || ! is_string($value['signature'] ?? null)) {
            return null;
        }

        return hash_equals($this->signature($user, $value['until'], $token), $value['signature']) ? $value['until'] : null;
    }

    protected function token(User $user): string
    {
        $token = $user->trusted_devices_token;

        if (Strings::filled($token) !== null) {
            return $token;
        }

        $token = Str::random(64);

        $user->forceFill([
            'trusted_devices_token' => $token,
        ])
            ->save();

        return $token;
    }

    protected function signature(User $user, int $until, string $token): string
    {
        return hash_hmac('sha256', $user->getAuthIdentifier() . '|' . $until, $token);
    }

    protected function cookieName(): string
    {
        return AuthConfig::string('trusted_devices.cookie');
    }
}
