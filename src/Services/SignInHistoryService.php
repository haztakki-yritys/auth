<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\UnrecognisedSignInReason;
use Haztakki\Auth\Events\SignedInFromNewDevice;
use Haztakki\Auth\Models\RecognisedDevice;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\UserCookie;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

class SignInHistoryService
{
    public function __construct(protected CountryService $countryService) {}

    /**
     * @internal
     */
    public function record(User $user, Request $request, bool $alert = true): void
    {
        if (! $this->recordsDevices()) {
            return;
        }

        $deviceId = $this->deviceId($request);
        $device = $this->recognisedDevice($user, $deviceId);
        $reason = $this->alertReason($device, $request);

        $this->saveSighting($user, $device, $deviceId, $request);

        if ($alert && $reason !== null) {
            SignedInFromNewDevice::dispatch($user, $reason);

            if (Feature::SignInAlerts->isEnabled()) {
                $this->sendAlert($user, $request, $reason);
            }
        }
    }

    public function isRecognised(User $user, Request $request): bool
    {
        $deviceId = $this->cookieDeviceId($request);

        return $this->recordsDevices()
            && $deviceId !== null
            && $this->recognisedDevice($user, $deviceId) instanceof RecognisedDevice;
    }

    /**
     * @internal
     */
    public function prune(): int
    {
        return AuthConfig::recognisedDeviceModel()::query()
            ->where('last_seen_at', '<', Date::now()->subDays(AuthConfig::integer('recognised_devices.retention_in_days')))
            ->delete();
    }

    protected function cookieName(): string
    {
        return AuthConfig::string('recognised_devices.cookie');
    }

    protected function recordsDevices(): bool
    {
        return Feature::SignInAlerts->isEnabled() || Feature::NewDeviceVerification->isEnabled();
    }

    protected function deviceId(Request $request): string
    {
        $deviceId = $this->cookieDeviceId($request) ?? (string) Str::uuid();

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
        return min(AuthConfig::integer('recognised_devices.cookie_lifetime_in_minutes'), UserCookie::BROWSER_COOKIE_LIMIT_IN_MINUTES);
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
        return $this->countryService->countryCode(RequestDetails::ip($request->ip()));
    }

    protected function saveSighting(User $user, ?RecognisedDevice $device, string $deviceId, Request $request): void
    {
        if (! $device instanceof RecognisedDevice) {
            $user->recognisedDevices()
                ->createOrFirst([
                    'device_id' => $deviceId,
                ], $this->sighting($request));

            return;
        }

        $device->forceFill($this->sighting($request, $device->country))->save();
    }

    /**
     * @return array{ip_address: string|null, user_agent: string|null, country: string|null, last_seen_at: CarbonInterface}
     */
    protected function sighting(Request $request, ?string $knownCountry = null): array
    {
        return [
            'ip_address' => RequestDetails::ip($request->ip()),
            'user_agent' => RequestDetails::userAgent($request->userAgent()),
            'country' => $this->country($request) ?? $knownCountry,
            'last_seen_at' => Date::now(),
        ];
    }

    protected function sendAlert(User $user, Request $request, UnrecognisedSignInReason $reason): void
    {
        $user->notify(AuthConfig::notification(
            'unrecognised_sign_in',
            $reason,
            Date::now(),
            RequestDetails::ip($request->ip()),
            RequestDetails::userAgent($request->userAgent()),
            $this->country($request),
        ));
    }

    protected function cookieDeviceId(Request $request): ?string
    {
        $deviceId = $request->cookie($this->cookieName());

        return is_string($deviceId) && Str::isUuid($deviceId) ? $deviceId : null;
    }
}
