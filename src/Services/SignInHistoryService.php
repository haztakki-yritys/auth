<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\TokenKeyUse;
use Haztakki\Auth\Enums\UnrecognisedSignInReason;
use Haztakki\Auth\Events\SignedInFromNewDevice;
use Haztakki\Auth\Models\RecognisedDevice;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Social\SocialProviderFactory;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\SignInRequest;
use Haztakki\Auth\Support\TokenKeys;
use Haztakki\Auth\Support\TokenString;
use Haztakki\Auth\Support\UserCookie;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use SensitiveParameter;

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
            $this->announceNewDevice($user, $request, $reason);
        }
    }

    // An application keeps a device key in place of the cookie a browser keeps.
    /**
     * @internal
     */
    public function recordClient(User $user, Request $request, #[SensitiveParameter] ?string $deviceKey, bool $alert = true): ?string
    {
        if (! $this->recordsDevices()) {
            return $deviceKey !== null && TokenString::isWellFormed($deviceKey, 'd') ? $deviceKey : null;
        }

        $device = $this->recognisedClient($user, $deviceKey);

        if (! TokenString::isWellFormed($deviceKey, 'd')) {
            $deviceKey = TokenString::generate('d');
        }

        $reason = $this->alertReason($device, $request);

        if ($device instanceof RecognisedDevice) {
            // Stored again under the current key, in case it was found under a previous one.
            $device->forceFill([
                ...$this->sighting($request, $device->country),
                'device_id' => TokenKeys::hash($deviceKey, TokenKeyUse::DeviceKeys),
            ])->save();
        } else {
            $this->saveSighting($user, null, TokenKeys::hash($deviceKey, TokenKeyUse::DeviceKeys), $request);
        }

        if ($alert && $reason !== null) {
            $this->announceNewDevice($user, $request, $reason);
        }

        return $deviceKey;
    }

    /**
     * @internal
     */
    public function isRecognisedClient(User $user, #[SensitiveParameter] ?string $deviceKey): bool
    {
        return $this->recordsDevices() && $this->recognisedClient($user, $deviceKey) instanceof RecognisedDevice;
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
        return AuthConfiguration::recognisedDeviceModel()::query()
            ->where('last_seen_at', '<', Date::now()->subDays(AuthConfiguration::integer('recognised_devices.retention_in_days')))
            ->delete();
    }

    protected function recognisedClient(User $user, #[SensitiveParameter] ?string $deviceKey): ?RecognisedDevice
    {
        if (! TokenString::isWellFormed($deviceKey, 'd')) {
            return null;
        }

        foreach (TokenKeys::all() as $key) {
            $device = $this->recognisedDevice($user, TokenKeys::hash($deviceKey, TokenKeyUse::DeviceKeys, $key));

            if ($device instanceof RecognisedDevice) {
                return $device;
            }
        }

        return null;
    }

    protected function cookieName(): string
    {
        return AuthConfiguration::string('recognised_devices.cookie');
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
        return min(AuthConfiguration::integer('recognised_devices.cookie_lifetime_in_minutes'), UserCookie::browserCookieLimitInMinutes());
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
            return AuthConfiguration::boolean('recognised_devices.alert_on_new_device') ? UnrecognisedSignInReason::Device : null;
        }

        return AuthConfiguration::boolean('recognised_devices.alert_on_new_country') && $this->changedCountry($device, $this->country($request))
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

    protected function announceNewDevice(User $user, Request $request, UnrecognisedSignInReason $reason): void
    {
        SignedInFromNewDevice::dispatch($user, $reason);

        if (Feature::SignInAlerts->isEnabled()) {
            $this->sendAlert($user, $request, $reason);
        }
    }

    protected function sendAlert(User $user, Request $request, UnrecognisedSignInReason $reason): void
    {
        $notification = AuthConfiguration::notification(
            'unrecognised_sign_in',
            $reason,
            Date::now(),
            RequestDetails::ip($request->ip()),
            RequestDetails::userAgent($request->userAgent()),
            $this->country($request),
            $this->providerName(),
        );

        // Sent once the sign-in is saved, so one that fails part-way sends no email.
        $user->getConnection()->afterCommit(function () use ($user, $notification): void {
            $user->notify($notification);
        });
    }

    protected function providerName(): ?string
    {
        $provider = SignInRequest::provider();

        return $provider === null ? null : App::make(SocialProviderFactory::class)->displayName($provider);
    }

    protected function cookieDeviceId(Request $request): ?string
    {
        $deviceId = $request->cookie($this->cookieName());

        return is_string($deviceId) && Str::isUuid($deviceId) ? $deviceId : null;
    }
}
