<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Contracts\Session\Session;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

class SignOutNoticeService
{
    /**
     * @internal
     */
    public function record(string $sessionId, SignOutReason $reason, ?string $note = null): void
    {
        Cache::put($this->sessionKey($sessionId), [
            'reason' => $reason->value,
            'note' => $this->cleanNote($note),
        ], $this->sessionExpiresAt());
    }

    /**
     * @internal
     *
     * @return array{reason: SignOutReason, note: string|null}|null
     */
    public function forSession(string $sessionId): ?array
    {
        $stored = Cache::get($this->sessionKey($sessionId));

        if (! is_array($stored)) {
            return null;
        }

        $reason = $this->storedReason($stored);

        if (! $reason instanceof SignOutReason) {
            return null;
        }

        return [
            'reason' => $reason,
            'note' => $this->cleanNote($stored['note'] ?? null),
        ];
    }

    // A shared session's ID can change more than once while its device is being
    // signed out, so its notice is kept by the device's row as well.
    /**
     * @internal
     */
    public function recordForDevice(DeviceSession $device, SignOutReason $reason, ?string $note = null): void
    {
        $this->record($this->deviceKey($device->getKey()), $reason, $note);
    }

    /**
     * @internal
     *
     * @return array{reason: SignOutReason, note: string|null}|null
     */
    public function forDevice(mixed $key): ?array
    {
        return is_int($key) || is_string($key) ? $this->forSession($this->deviceKey($key)) : null;
    }

    /**
     * @internal
     *
     * @return array{reason: SignOutReason, note: string|null}|null
     */
    public function forCurrentSession(Session $session): ?array
    {
        return $this->forSession($session->getId())
            ?? (CurrentGuard::sharesSession() ? $this->forDevice($session->get(CurrentGuard::deviceSessionKey())) : null);
    }

    /**
     * @internal
     */
    public function recordForToken(string $tokenHash, SignOutReason $reason, ?string $note = null, ?string $dpopJkt = null): void
    {
        Cache::put($this->tokenKey($tokenHash), [
            'reason' => $reason->value,
            'note' => $this->cleanNote($note),
            'jkt' => $dpopJkt,
        ], $this->tokenExpiresAt());
    }

    /**
     * @internal
     *
     * @param  list<string>  $tokenHashes
     * @return array{reason: SignOutReason, note: string|null}|null
     */
    public function forToken(array $tokenHashes, ?string $dpopJkt = null): ?array
    {
        foreach ($tokenHashes as $tokenHash) {
            $stored = Cache::get($this->tokenKey($tokenHash));

            $reason = is_array($stored) ? $this->storedReason($stored) : null;

            // A bound token's notice is only for whoever also holds its key, not for someone with a copy of the token.
            $boundTo = is_array($stored) ? ($stored['jkt'] ?? null) : null;

            if (is_string($boundTo) && ($dpopJkt === null || ! hash_equals($boundTo, $dpopJkt))) {
                return null;
            }

            if ($reason instanceof SignOutReason) {
                return [
                    'reason' => $reason,
                    'note' => $this->cleanNote($stored['note'] ?? null),
                ];
            }
        }

        return null;
    }

    /**
     * @internal
     */
    public function storeNote(string $note): string
    {
        $token = Str::random($this->noteTokenLength());

        Cache::put($this->noteKey($token), trim($note), $this->expiresAt());

        return $token;
    }

    public function findNote(?string $token): ?string
    {
        if (! $this->isNoteToken($token)) {
            return null;
        }

        return $this->cleanNote(Cache::get($this->noteKey($token)));
    }

    protected function sessionKey(string $sessionId): string
    {
        return $this->cachePrefix().'.session.'.$sessionId;
    }

    protected function deviceKey(mixed $key): string
    {
        return 'device.'.(is_int($key) || is_string($key) ? $key : '');
    }

    protected function tokenKey(string $tokenHash): string
    {
        return $this->cachePrefix().'.token.'.$tokenHash;
    }

    // An application may not open for weeks, so a token's notice lasts as long as the token could have.
    protected function tokenExpiresAt(): CarbonInterface
    {
        $minutes = AuthConfig::nullableInteger('sign_out_notices.expiry_in_minutes') ?? 0;

        $tokenMinutes = (AuthConfig::nullableInteger('tokens.idle_expiry_in_days') ?? $this->unusedTokenNoticeInDays()) * 60 * 24;

        return Date::now()->addMinutes(max($minutes, $tokenMinutes));
    }

    protected function cleanNote(mixed $note): ?string
    {
        if (! is_string($note) || trim($note) === '') {
            return null;
        }

        return trim($note);
    }

    protected function expiresAt(): CarbonInterface
    {
        return Date::now()->addMinutes(AuthConfig::nullableInteger('sign_out_notices.expiry_in_minutes') ?? AuthConfig::sessionLifetimeInMinutes());
    }

    // A shared session's notice is what signs a device out when its session moved to a
    // new ID during the sign-out, so it lasts at least as long as the session does.
    protected function sessionExpiresAt(): CarbonInterface
    {
        if (! CurrentGuard::sharesSession()) {
            return $this->expiresAt();
        }

        return $this->expiresAt()->max(Date::now()->addMinutes(AuthConfig::sessionLifetimeInMinutes()));
    }

    /**
     * @param  array<mixed>  $stored
     */
    protected function storedReason(array $stored): ?SignOutReason
    {
        $reason = $stored['reason'] ?? null;

        if (! is_string($reason)) {
            return null;
        }

        return SignOutReason::tryFrom($reason) ?? SignOutReason::SignedOut;
    }

    protected function noteKey(string $token): string
    {
        return $this->cachePrefix().'.note.'.$token;
    }

    /**
     * @phpstan-assert-if-true string $token
     */
    protected function isNoteToken(?string $token): bool
    {
        return is_string($token) && preg_match('/^[A-Za-z0-9]{'.$this->noteTokenLength().'}$/', $token) === 1;
    }

    protected function cachePrefix(): string
    {
        return AuthConfig::string('sign_out_notices.cache_prefix');
    }

    protected function noteTokenLength(): int
    {
        return 40;
    }

    // A token that never expires from going unused still has its notice kept this long.
    protected function unusedTokenNoticeInDays(): int
    {
        return 90;
    }
}
