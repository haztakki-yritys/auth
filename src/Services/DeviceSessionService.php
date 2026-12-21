<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\DeviceSessionEnded;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\StoredSession;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection as EloquentCollection;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Session;

class DeviceSessionService
{
    protected const string SESSION_KEY = 'haztakki-auth.device_session';

    public function __construct(
        protected ImpersonationService $impersonationService,
        protected RememberService $rememberService,
    ) {}

    /**
     * @internal
     */
    public function touch(User $user, string $sessionId, ?string $ip, ?string $userAgent): void
    {
        Feature::DeviceSessions->ensureEnabled();

        if ($sessionId === '' || $this->isRecentlyTouched($user, $sessionId)) {
            return;
        }

        $this->rekey($user, $sessionId);

        $deviceSession = $this->query()
            ->updateOrCreate([
                'session_id' => $sessionId,
            ], [
                'user_id' => $user->getKey(),
                'ip_address' => RequestDetails::ip($ip),
                'user_agent' => RequestDetails::userAgent($userAgent),
                'last_activity' => Date::now()->getTimestamp(),
                ...$this->remembered(),
            ]);

        if (CurrentGuard::sharesSession()) {
            Session::put(static::SESSION_KEY, $deviceSession->getKey());
        }

        $this->pruneExpired($user);
    }

    /**
     * @internal
     */
    public function start(User $user, Request $request): void
    {
        $owner = $this->tracks($request) ? $this->ownerFor($user) : null;

        if ($owner instanceof User) {
            $this->touch($owner, $request->session()->getId(), $request->ip(), $request->userAgent());
        }
    }

    /**
     * @internal
     *
     * Moves this device's row to the session's new ID after the application regenerates
     * it, such as when a player signs in, so signing the device out still reaches it.
     */
    public function follow(User $user, Request $request): void
    {
        $owner = $this->tracks($request) ? $this->ownerFor($user) : null;

        if ($owner instanceof User) {
            $this->rekey($owner, $request->session()->getId());
        }
    }

    /**
     * @internal
     */
    public function otherDevice(User $user, string $identifier, ?DeviceSession $current): ?DeviceSession
    {
        Feature::DeviceSessions->ensureEnabled();

        return $this->query()
            ->where('user_id', $user->getKey())
            ->when($current instanceof DeviceSession, fn (Builder $query): Builder => $query->whereKeyNot($current?->getKey()))
            ->whereIdentifier($identifier)
            ->first();
    }

    /**
     * @internal
     */
    public function ownerFor(User $user): ?User
    {
        return $this->impersonationService->isImpersonating() ? $this->impersonationService->impersonator() : $user;
    }

    /**
     * @internal
     */
    public function forget(string $sessionId): void
    {
        Feature::DeviceSessions->ensureEnabled();

        StoredSession::end($sessionId);

        $this->end($this->query()->where('session_id', $sessionId), DeviceSessionEndReason::SignedOutRemotely);
    }

    /**
     * @internal
     *
     * Ends one device of either kind, even with device sessions off, so a token can always be revoked. A session is
     * destroyed in the session store, and a token's row is its only copy. Returns whether it was still there.
     */
    public function revoke(DeviceSession $device, DeviceSessionEndReason $reason): bool
    {
        return $this->destroyAndEnd(new EloquentCollection([$device]), $reason) > 0;
    }

    /**
     * @internal
     *
     * @return EloquentCollection<int, DeviceSession>
     */
    public function forUser(User $user): EloquentCollection
    {
        if (! Feature::DeviceSessions->isEnabled()) {
            return new EloquentCollection;
        }

        return $this->query()
            ->where('user_id', $user->getKey())
            ->get();
    }

    /**
     * @internal
     *
     * @param  EloquentCollection<int, DeviceSession>  $sessions
     */
    public function destroyAndEnd(EloquentCollection $sessions, DeviceSessionEndReason $reason): int
    {
        foreach ($sessions as $deviceSession) {
            if ($deviceSession->session_id !== null) {
                StoredSession::end($deviceSession->session_id);
            }
        }

        return $this->endAll($sessions, $reason);
    }

    /**
     * @internal
     */
    public function release(User $user, string $sessionId): void
    {
        Feature::DeviceSessions->ensureEnabled();

        if ($sessionId === '') {
            return;
        }

        $this->end($this->query()
            ->where('session_id', $sessionId)
            ->where('user_id', $user->getKey()), DeviceSessionEndReason::SignedOut);
    }

    /**
     * @return Collection<int, DeviceSession>
     */
    public function active(User $user): Collection
    {
        Feature::DeviceSessions->ensureEnabled();

        return $this->query()
            ->where('user_id', $user->getKey())
            ->whereNot(fn (Builder $query) => $this->whereExpired($query))
            ->orderByDesc('last_activity')
            ->get();
    }

    /**
     * @internal
     *
     * @return Collection<int, DeviceSession>
     */
    public function others(User $user, ?DeviceSession $except): Collection
    {
        Feature::DeviceSessions->ensureEnabled();

        return $this->query()
            ->where('user_id', $user->getKey())
            ->when($except instanceof DeviceSession, fn (Builder $query): Builder => $query->whereKeyNot($except?->getKey()))
            ->get();
    }

    /**
     * @internal
     */
    public function current(User $user): ?DeviceSession
    {
        Feature::DeviceSessions->ensureEnabled();

        return CurrentDevice::for($user);
    }

    /**
     * @internal
     */
    public function isExpired(DeviceSession $device): bool
    {
        if (! $device->isToken()) {
            return $device->last_activity < $this->expiredBefore();
        }

        $idleBefore = $this->tokenIdleBefore();

        return ($idleBefore !== null && $device->last_activity < $idleBefore)
            || ($device->expires_at !== null && ! $device->expires_at->isFuture());
    }

    public function refreshIntervalInSeconds(): int
    {
        return AuthConfig::integer('device_sessions.refresh_interval_in_seconds');
    }

    /**
     * @internal
     */
    public function prune(): int
    {
        $pruned = 0;

        $this->query()
            ->where(fn (Builder $query) => $this->whereExpired($query))
            ->chunkById(500, function (EloquentCollection $sessions) use (&$pruned): void {
                $this->endAll($sessions, DeviceSessionEndReason::Expired);

                $pruned += $sessions->count();
            });

        return $pruned;
    }

    /**
     * @return Builder<DeviceSession>
     */
    protected function query(): Builder
    {
        return AuthConfig::deviceSessionModel()::query();
    }

    /**
     * @param  Builder<DeviceSession>  $sessions
     */
    protected function end(Builder $sessions, DeviceSessionEndReason $reason): void
    {
        $this->endAll($sessions->get(), $reason);
    }

    /**
     * @param  EloquentCollection<int, DeviceSession>  $sessions
     */
    /**
     * Each device is removed on its own, so when two requests end the same one, only one says it ended.
     *
     * @param  EloquentCollection<int, DeviceSession>  $sessions
     */
    protected function endAll(EloquentCollection $sessions, DeviceSessionEndReason $reason): int
    {
        $ended = 0;

        foreach ($sessions as $deviceSession) {
            $deleted = $this->query()
                ->whereKey($deviceSession->getKey())
                ->delete();

            if ($deleted > 0) {
                DeviceSessionEnded::dispatch($deviceSession, $reason);

                $ended++;
            }
        }

        return $ended;
    }

    /**
     * @return array{remember_choice: string|null, remembered_until: CarbonInterface|null}
     */
    protected function remembered(): array
    {
        $remembered = $this->rememberService->current();

        return [
            'remember_choice' => $remembered['choice'] ?? null,
            'remembered_until' => isset($remembered['until']) ? Date::createFromTimestamp($remembered['until'], date_default_timezone_get()) : null,
        ];
    }

    protected function tracks(Request $request): bool
    {
        return Feature::DeviceSessions->isEnabled() && $request->hasSession() && ! CurrentDevice::isToken($request);
    }

    /**
     * Gives the row this session last touched its new ID, unless a row already has it.
     */
    protected function rekey(User $user, string $sessionId): void
    {
        $key = Session::get(static::SESSION_KEY);

        if (! CurrentGuard::sharesSession() || $key === null || $sessionId === '') {
            return;
        }

        $taken = $this->query()
            ->where('session_id', $sessionId)
            ->exists();

        if ($taken) {
            return;
        }

        $this->query()
            ->whereKey($key)
            ->where('user_id', $user->getKey())
            ->whereNotNull('session_id')
            ->update(['session_id' => $sessionId]);
    }

    protected function isRecentlyTouched(User $user, string $sessionId): bool
    {
        $session = $this->query()
            ->where('session_id', $sessionId)
            ->first();

        return $session instanceof DeviceSession
            && $session->isFor($user)
            && $this->secondsSince($session->last_activity) < $this->refreshIntervalInSeconds();
    }

    protected function secondsSince(int $timestamp): int
    {
        return Date::now()->getTimestamp() - $timestamp;
    }

    protected function pruneExpired(User $user): void
    {
        $this->end($this->query()
            ->where('user_id', $user->getKey())
            ->where(fn (Builder $query) => $this->whereExpired($query)), DeviceSessionEndReason::Expired);
    }

    /**
     * Sessions end with the session lifetime. Tokens end when idle too long, or at their own end.
     *
     * @param  Builder<DeviceSession>  $query
     */
    protected function whereExpired(Builder $query): void
    {
        $idleBefore = $this->tokenIdleBefore();

        $query
            ->where(fn (Builder $sessions) => $sessions
                ->whereNull('token_hash')
                ->where('last_activity', '<', $this->expiredBefore()))
            ->orWhere(fn (Builder $tokens) => $tokens
                ->whereNotNull('token_hash')
                ->where(fn (Builder $ended) => $ended
                    ->when($idleBefore !== null, fn (Builder $idle) => $idle->where('last_activity', '<', $idleBefore))
                    ->orWhere(fn (Builder $ended) => $ended
                        ->whereNotNull('expires_at')
                        ->where('expires_at', '<=', Date::now()))));
    }

    protected function expiredBefore(): int
    {
        return Date::now()
            ->subMinutes(AuthConfig::sessionLifetimeInMinutes())
            ->getTimestamp();
    }

    /**
     * Null when tokens.idle_expiry_in_days is null, so tokens never end by going unused.
     */
    protected function tokenIdleBefore(): ?int
    {
        $days = AuthConfig::nullableInteger('tokens.idle_expiry_in_days');

        return $days === null ? null : Date::now()
            ->subDays($days)
            ->getTimestamp();
    }
}
