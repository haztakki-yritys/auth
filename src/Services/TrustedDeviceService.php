<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\DpopMode;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\TokenKeyUse;
use Haztakki\Auth\Events\DeviceTrusted;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\Strings;
use Haztakki\Auth\Support\TokenKeys;
use Haztakki\Auth\Support\UserCookie;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Encryption\Encrypter;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Request as RequestFacade;
use Illuminate\Support\Str;
use SensitiveParameter;

class TrustedDeviceService
{
    public function __construct(
        protected ImpersonationService $impersonationService,
    ) {}

    public function trust(User $user): void
    {
        Feature::TrustedDevices->ensureEnabled();

        $days = AuthConfiguration::integer('trusted_devices.trust_duration_in_days');

        $this->queueCookie(
            $user,
            Date::now()
                ->addDays($days)
                ->getTimestamp(),
        );

        DeviceTrusted::dispatch($user, $days);
    }

    // It's encrypted under a key derived from the token key, so APP_KEY
    // can't open it, and it's signed with the user's trust token, so
    // forgetting devices ends it. With a DPoP key, it only works
    // alongside that key, so a copy is of no use anywhere else.
    /**
     * @internal
     */
    public function trustClient(User $user, ?string $dpopJkt = null): string
    {
        Feature::TrustedDevices->ensureEnabled();

        $days = AuthConfiguration::integer('trusted_devices.trust_duration_in_days');

        $trustKey = $this->clientTrustKey(
            $user,
            Date::now()
                ->addDays($days)
                ->getTimestamp(),
            $dpopJkt,
        );

        DeviceTrusted::dispatch($user, $days);

        return $trustKey;
    }

    // The application's trust key stops working once it changes its
    // own password, turns two-factor on again, or signs the other
    // devices out, so this one goes back to it as `trust_key`.
    public function renewedTrustKey(?Request $request = null): ?string
    {
        $trustKey = ($request ?? RequestFacade::instance())->attributes->get($this->renewedTrustKeyAttribute());

        return is_string($trustKey) ? $trustKey : null;
    }

    /**
     * @internal
     */
    public function isTrustedClient(User $user, #[SensitiveParameter] ?string $trustKey, ?string $dpopJkt = null): bool
    {
        return $this->clientTrust($user, $trustKey, $dpopJkt) !== null;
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
        $request = RequestFacade::instance();

        $impersonating = $this->impersonationService->isImpersonating();

        $until = $impersonating ? null : $this->trustedUntil($user, $request);

        $client = $impersonating ? null : $this->currentClientTrust($user, $request);

        if (! $this->clearToken($user)) {
            return;
        }

        if ($until !== null) {
            $this->queueCookie($user, $until);

            // The new cookie only reaches the browser with the response, so this request still counts as trusted.
            $request->attributes->set($this->keptTrustedKey($user), $until);
        }

        // An application keeps its trust the same way, with a new key for the same time and DPoP key.
        if ($client !== null) {
            $request->attributes->set($this->renewedTrustKeyAttribute(), $this->clientTrustKey($user, $client['until'], $client['jkt']));
        }
    }

    /**
     * @internal
     */
    public function dropRenewedTrustKey(): void
    {
        RequestFacade::instance()->attributes->remove($this->renewedTrustKeyAttribute());
    }

    public function forgetAllDevices(User $user): void
    {
        // Nothing kept earlier in this request survives forgetting every device.
        RequestFacade::instance()->attributes->remove($this->keptTrustedKey($user));

        $this->dropRenewedTrustKey();

        if ($this->clearToken($user)) {
            UserCookie::forget($this->cookieName());
        }
    }

    /**
     * @return array{until: int, jkt: ?string}|null
     */
    protected function clientTrust(User $user, #[SensitiveParameter] ?string $trustKey, ?string $dpopJkt): ?array
    {
        if (! Feature::TrustedDevices->isEnabled() || $trustKey === null || strlen($trustKey) > $this->maxTrustKeyLength()) {
            return null;
        }

        $token = Strings::filled($user->trusted_devices_token);

        if ($token === null) {
            return null;
        }

        foreach (TokenKeys::all() as $key) {
            try {
                $value = json_decode($this->encrypter($key)->decryptString($trustKey), true);
            } catch (DecryptException) {
                continue;
            }

            if (! is_array($value) || ($value['user'] ?? null) !== (string) $user->getAuthIdentifier() || ! is_int($value['until'] ?? null) || ! is_string($value['signature'] ?? null)) {
                return null;
            }

            $boundTo = $value['jkt'] ?? null;

            // A trust key given without a proof stops working once proofs are required, as its token would.
            if ($boundTo === null && DpopMode::configured() === DpopMode::Required) {
                return null;
            }

            if ($boundTo !== null && (! is_string($boundTo) || $dpopJkt === null || ! hash_equals($boundTo, $dpopJkt))) {
                return null;
            }

            if ($value['until'] <= Date::now()->getTimestamp() || ! hash_equals($this->signature($user, $value['until'], $token), $value['signature'])) {
                return null;
            }

            return [
                'until' => $value['until'],
                'jkt' => $boundTo,
            ];
        }

        return null;
    }

    // The token guard has already checked the request's proof against the DPoP key its token is bound to.
    /**
     * @return array{until: int, jkt: ?string}|null
     */
    protected function currentClientTrust(User $user, Request $request): ?array
    {
        $device = CurrentDevice::token($request);

        if ($device === null || ! CurrentDevice::isToken($request) || ! $device->isFor($user)) {
            return null;
        }

        // An application that signed itself out along with the rest keeps no trust either.
        $stillThere = $device->newQuery()
            ->whereKey($device->getKey())
            ->exists();

        if (! $stillThere) {
            return null;
        }

        // A second call in the same request reads the key the first one issued, as the old one no longer works.
        $trustKey = $request->attributes->get($this->renewedTrustKeyAttribute()) ?? $request->input('trust_key');

        return is_string($trustKey) ? $this->clientTrust($user, $trustKey, $device->dpop_jkt) : null;
    }

    protected function clientTrustKey(User $user, int $until, ?string $dpopJkt): string
    {
        return $this->encrypter(TokenKeys::current())->encryptString((string) json_encode([
            'user' => (string) $user->getAuthIdentifier(),
            'until' => $until,
            'signature' => $this->signature($user, $until, $this->token($user)),
            'jkt' => $dpopJkt,
        ]));
    }

    protected function keptTrustedKey(User $user): string
    {
        return 'haztakki-auth.trusted-devices.kept.'.$user->getAuthIdentifier();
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
        $kept = $request->attributes->get($this->keptTrustedKey($user));

        if (is_int($kept) && $kept > Date::now()->getTimestamp()) {
            return $kept;
        }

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

        $token = Str::random($this->trustTokenLength());

        $user->forceFill([
            'trusted_devices_token' => $token,
        ])
            ->save();

        return $token;
    }

    protected function signature(User $user, int $until, string $token): string
    {
        return hash_hmac('sha256', $user->getAuthIdentifier().'|'.$until, $token);
    }

    protected function encrypter(#[SensitiveParameter] string $key): Encrypter
    {
        return new Encrypter(TokenKeys::derive($key, TokenKeyUse::TrustKeys), 'aes-256-gcm');
    }

    protected function cookieName(): string
    {
        return AuthConfiguration::string('trusted_devices.cookie');
    }

    protected function renewedTrustKeyAttribute(): string
    {
        return 'haztakki-auth.trusted-devices.renewed-trust-key';
    }

    // Far longer than any trust key this issues, so junk isn't decrypted.
    protected function maxTrustKeyLength(): int
    {
        return 1000;
    }

    protected function trustTokenLength(): int
    {
        return 64;
    }
}
