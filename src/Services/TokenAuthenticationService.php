<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\DpopMode;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\DeviceTokenProofFailed;
use Haztakki\Auth\Events\TokenAddressBlocked;
use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Exceptions\TokenKeyException;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Dpop;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\TokenFailure;
use Haztakki\Auth\Support\TokenKeys;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Log;
use SensitiveParameter;

/**
 * @internal
 */
class TokenAuthenticationService
{
    public function __construct(
        protected DeviceTokenService $deviceTokenService,
        protected DeviceSessionService $deviceSessionService,
        protected SignOutNoticeService $signOutNoticeService,
        protected ThrottleService $throttleService,
        protected ImpersonationService $impersonationService,
    ) {}

    public function authenticate(Request $request): ?DeviceSession
    {
        TokenFailure::forget($request);

        if (! Feature::ApiTokens->isEnabled() || ! Feature::DeviceSessions->isEnabled()) {
            return null;
        }

        $credentials = $this->credentials($request);

        if ($credentials === null) {
            return null;
        }

        [$scheme, $token] = $credentials;

        $device = $this->deviceFor($request, $scheme, $token);

        if ($device instanceof DeviceSession) {
            TokenFailure::forget($request);

            $this->deviceTokenService->touch($device, $request);
        }

        return $device;
    }

    // A good token gets in even from a blocked address, so junk sent from a shared
    // address, such as a mobile network's, can't lock out everyone behind it.
    // Tokens are too long to guess, so the limit only spares the server.
    protected function deviceFor(Request $request, string $scheme, #[SensitiveParameter] string $token): ?DeviceSession
    {
        $address = RequestDetails::throttleAddress($request->ip());

        $blockedFor = $this->throttleService->blockedFor('tokens', $address);

        $device = $this->checkedDevice($request, $scheme, $token, $address, $blockedFor === null);

        // Being told to use a new nonce reveals nothing, and a good token's first call after a while needs one.
        if (! $device instanceof DeviceSession && $blockedFor !== null && TokenFailure::for($request)?->code !== 'use_dpop_nonce') {
            return $this->fail($request, TokenFailure::throttled($blockedFor));
        }

        return $device;
    }

    protected function checkedDevice(Request $request, string $scheme, #[SensitiveParameter] string $token, string $address, bool $count): ?DeviceSession
    {
        if (AuthConfig::boolean('tokens.require_https') && ! $request->isSecure() && ! App::environment('local')) {
            return $this->fail($request, TokenFailure::insecure());
        }

        // Reported once an hour, as anyone can send a token.
        if (! TokenKeys::isConfigured()) {
            Cache::add('haztakki-auth.tokens.key-reported', true, $this->reportIntervalInSeconds()) && Exceptions::report(new TokenKeyException('Application tokens are refused until [haztakki-auth.tokens.key] is set correctly. Run "php artisan haztakki:auth:token-key:status".'));

            return $this->fail($request, TokenFailure::invalidToken());
        }

        $device = $this->deviceTokenService->find($token);

        // A blocked address sending tokens that don't exist gets no further, so it costs no signature check.
        if (! $device instanceof DeviceSession && ! $count) {
            return $this->fail($request, TokenFailure::invalidToken());
        }

        $thumbprint = null;

        if ($scheme === 'dpop') {
            try {
                $thumbprint = Dpop::verify($request, $token);
            } catch (DpopException $exception) {
                if ($exception->error !== 'use_dpop_nonce') {
                    $this->countFailure($address, $count);

                    $this->proofFailed($device, $exception->error);
                }

                return $this->fail($request, TokenFailure::dpop($exception));
            }
        }

        if (! $device instanceof DeviceSession) {
            $this->countFailure($address, $count);

            $notice = $this->signOutNoticeService->forToken($this->deviceTokenService->hashes($token), $thumbprint);

            return $this->fail($request, $notice === null ? TokenFailure::invalidToken() : TokenFailure::signedOut($notice['reason'], $notice['note']));
        }

        if (! $this->isProofAcceptable($device, $thumbprint)) {
            $this->countFailure($address, $count);

            $this->proofFailed($device, $thumbprint === null ? 'proof_missing' : 'wrong_key');

            return $this->fail($request, TokenFailure::invalidToken());
        }

        if ($this->deviceSessionService->isExpired($device)) {
            $this->deviceTokenService->revoke($device, DeviceSessionEndReason::Expired);

            return $this->fail($request, TokenFailure::invalidToken());
        }

        if (! $device->user instanceof User) {
            return $this->fail($request, TokenFailure::invalidToken());
        }

        if ($device->isImpersonation() && ! $this->impersonationService->canContinue($device)) {
            $this->deviceTokenService->revoke($device, DeviceSessionEndReason::SignedOutRemotely);

            return $this->fail($request, TokenFailure::invalidToken());
        }

        return $device;
    }

    protected function countFailure(string $address, bool $count): void
    {
        if (! $count) {
            return;
        }

        $this->throttleService->count('tokens', $address);

        $blockedFor = $this->throttleService->blockedFor('tokens', $address);

        if ($blockedFor !== null) {
            $this->addressBlocked($address, $blockedFor);
        }
    }

    // Logged once per block, however many requests arrive at once, so a flood costs one entry.
    protected function addressBlocked(string $address, int $seconds): void
    {
        if (! Cache::add($this->cacheKey('blocked', $address), true, $seconds)) {
            return;
        }

        Log::warning('Application tokens from one address are refused for a while after too many bad ones.', [
            'address' => $address,
            'seconds' => $seconds,
        ]);

        TokenAddressBlocked::dispatch($address, $seconds);
    }

    // Only a token bound to a key says anything about its owner, as without the key it's a copy. This is
    // logged at most once an hour per token, so an application with a wrong clock doesn't fill the log.
    protected function proofFailed(?DeviceSession $device, string $reason): void
    {
        // An expired token is no one's device any more, so its owner isn't told about it.
        if (! $device instanceof DeviceSession || ! $device->isBound() || ! $device->user instanceof User || $this->deviceSessionService->isExpired($device)) {
            return;
        }

        if (Cache::add($this->cacheKey('proof-failed', (string) $device->getKey()), true, $this->reportIntervalInSeconds())) {
            DeviceTokenProofFailed::dispatch($device->user, $device, $reason);
        }
    }

    protected function cacheKey(string $name, string $key): string
    {
        return AuthConfig::string('tokens.cache_prefix').'.'.$name.'.'.hash('sha256', $key);
    }

    // A bound token needs a proof from its own key, whatever tokens.dpop says now. An
    // unbound token is a bearer token, accepted only while tokens.dpop allows them.
    protected function isProofAcceptable(DeviceSession $device, ?string $thumbprint): bool
    {
        if ($device->isBound()) {
            return $thumbprint !== null && hash_equals((string) $device->dpop_jkt, $thumbprint);
        }

        return $thumbprint === null && DpopMode::configured() !== DpopMode::Required;
    }

    /**
     * @return array{0: string, 1: string}|null
     */
    protected function credentials(Request $request): ?array
    {
        $header = $request->headers->get('Authorization');

        if (! is_string($header) || preg_match('/^(DPoP|Bearer) +(\S+)\s*$/i', $header, $matches) !== 1) {
            return null;
        }

        return [strtolower($matches[1]), $matches[2]];
    }

    protected function fail(Request $request, TokenFailure $failure): null
    {
        TokenFailure::record($request, $failure);

        return null;
    }

    protected function reportIntervalInSeconds(): int
    {
        return 3600;
    }
}
