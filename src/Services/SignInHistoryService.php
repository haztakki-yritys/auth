<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\UnrecognisedSignInReason;
use Haztakki\Auth\Models\RecognisedDevice;
use Haztakki\Auth\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

class SignInHistoryService
{
    public function __construct(protected CountryService $countryService) {}

    /**
     * Does nothing when sign-in alerts are switched off, so no device is
     * stored and no country is looked up.
     */
    public function record(User $user, Request $request, bool $alert = true): void
    {
        if (! Feature::SignInAlerts->isEnabled()) {
            return;
        }

        $deviceId = $this->deviceId($request);
        $device = $this->recognisedDevice($user, $deviceId);
        $reason = $this->alertReason($device, $request);

        $this->saveSighting($user, $device, $deviceId, $request);

        if ($alert && $reason !== null) {
            $this->sendAlert($user, $request, $reason);
        }
    }

    public function cookieName(): string
    {
        return AuthConfig::string('recognised_devices.cookie');
    }

    protected function deviceId(Request $request): string
    {
        return $this->cookieDeviceId($request) ?? $this->queueNewDeviceId();
    }

    protected function queueNewDeviceId(): string
    {
        $deviceId = (string) Str::uuid();

        Cookie::queue(Cookie::make(
            $this->cookieName(),
            $deviceId,
            $this->deviceCookieLifetimeInMinutes(),
            httpOnly: true,
            sameSite: 'lax',
        ));

        return $deviceId;
    }

    protected function deviceCookieLifetimeInMinutes(): int
    {
        return AuthConfig::integer('recognised_devices.cookie_lifetime');
    }

    protected function recognisedDevice(User $user, string $deviceId): ?RecognisedDevice
    {
        return $user->recognisedDevices()
            ->where('device_id', $deviceId)
            ->first();
    }

    protected function alertReason(?RecognisedDevice $device, Request $request): ?UnrecognisedSignInReason
    {
        if (! $device instanceof RecognisedDevice) {
            return AuthConfig::boolean('recognised_devices.alert_on_new_device') ? UnrecognisedSignInReason::Device : null;
        }

        return AuthConfig::boolean('recognised_devices.alert_on_new_country') && $this->changedCountry($device, $this->country($request))
            ? UnrecognisedSignInReason::Location
            : null;
    }

    protected function changedCountry(RecognisedDevice $device, ?string $country): bool
    {
        return is_string($device->country) && is_string($country) && $device->country !== $country;
    }

    protected function country(Request $request): ?string
    {
        return $this->countryService->countryCode($this->ip($request));
    }

    protected function ip(Request $request): string
    {
        return (string) $request->ip();
    }

    /**
     * Two sign-ins on a new device at once both create it, so the second
     * finds the first one's row instead of failing.
     */
    protected function saveSighting(User $user, ?RecognisedDevice $device, string $deviceId, Request $request): void
    {
        if (! $device instanceof RecognisedDevice) {
            $user->recognisedDevices()
                ->createOrFirst([
                    'device_id' => $deviceId,
                ], $this->sighting($request));

            return;
        }

        $device->forceFill([
            ...$this->sighting($request),
            'country' => $this->country($request) ?? $device->country,
        ])
            ->save();
    }

    /**
     * @return array{ip_address: string, user_agent: string|null, country: string|null, last_seen_at: CarbonInterface}
     */
    protected function sighting(Request $request): array
    {
        return [
            'ip_address' => $this->ip($request),
            'user_agent' => $request->userAgent(),
            'country' => $this->country($request),
            'last_seen_at' => Date::now(),
        ];
    }

    protected function sendAlert(User $user, Request $request, UnrecognisedSignInReason $reason): void
    {
        $user->notify(AuthConfig::notification(
            'unrecognised_sign_in',
            $reason,
            Date::now(),
            $this->ip($request),
            $request->userAgent(),
            $this->country($request),
        ));
    }

    private function cookieDeviceId(Request $request): ?string
    {
        $deviceId = $request->cookie($this->cookieName());

        return is_string($deviceId) && Str::isUuid($deviceId) ? $deviceId : null;
    }
}
