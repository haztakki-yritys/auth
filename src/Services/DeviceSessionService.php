<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\DeviceSessionEnded;
use Haztakki\Auth\Events\ImpersonationEnded;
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
            Session::put($this->sessionKey(), $deviceSession->getKey());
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

    // The application regenerates the session's ID, such as when a player signs in,
    // so the row moves to the new ID, where signing the device out still finds it.
    /**
     * @internal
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
            ->belongingTo($user)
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

        $this->end($this->query()->withSessionId($sessionId), DeviceSessionEndReason::SignedOutRemotely);
    }

    // This works with device sessions off too, so a token can always be revoked.
    /**
     * @internal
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
            ->belongingTo($user)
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
            if ($deviceSession->hasSession()) {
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
            ->withSessionId($sessionId)
            ->belongingTo($user), DeviceSessionEndReason::SignedOut);
    }

    /**
     * @return Collection<int, DeviceSession>
     */
    public function active(User $user): Collection
    {
        Feature::DeviceSessions->ensureEnabled();

        return $this->query()
            ->belongingTo($user)
            ->whereNull('impersonator_id')
            ->whereNot(fn (Builder $query): Builder => $this->whereExpired($query))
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
            ->belongingTo($user)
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
            || $device->hasPassedExpiry();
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
            ->where(fn (Builder $query): Builder => $this->whereExpired($query))
            ->chunkById($this->pruneBatchSize(), function (EloquentCollection $sessions) use (&$pruned): void {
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

    // Each device is removed on its own, so when two requests end the same one, only one says it ended.
    /**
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

                $this->announceImpersonationEnd($deviceSession);

                $this->endImpersonationsFrom($deviceSession);

                $ended++;
            }
        }

        return $ended;
    }

    protected function announceImpersonationEnd(DeviceSession $deviceSession): void
    {
        $user = $deviceSession->isImpersonation() ? $deviceSession->user : null;

        if ($user instanceof User && $deviceSession->impersonator instanceof User) {
            ImpersonationEnded::dispatch($user, $deviceSession->impersonator);
        }
    }

    // An administrator's impersonation in an application lasts no longer than the device they started it from.
    protected function endImpersonationsFrom(DeviceSession $deviceSession): void
    {
        if ($deviceSession->isImpersonation()) {
            return;
        }

        $this->end($this->query()->where('impersonator_device_id', $deviceSession->getKey()), DeviceSessionEndReason::SignedOutRemotely);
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

    protected function rekey(User $user, string $sessionId): void
    {
        $key = Session::get($this->sessionKey());

        if ($key === null || $sessionId === '') {
            return;
        }

        $taken = $this->query()
            ->withSessionId($sessionId)
            ->exists();

        if ($taken) {
            return;
        }

        $this->query()
            ->whereKey($key)
            ->belongingTo($user)
            ->whereNotNull('session_id')
            ->update(['session_id' => $sessionId]);
    }

    protected function isRecentlyTouched(User $user, string $sessionId): bool
    {
        $session = $this->query()
            ->withSessionId($sessionId)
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
            ->belongingTo($user)
            ->where(fn (Builder $query): Builder => $this->whereExpired($query)), DeviceSessionEndReason::Expired);
    }

    /**
     * @param  Builder<DeviceSession>  $query
     * @return Builder<DeviceSession>
     */
    protected function whereExpired(Builder $query): Builder
    {
        $idleBefore = $this->tokenIdleBefore();

        return $query
            ->where(fn (Builder $sessions): Builder => $sessions
                ->whereNull('token_hash')
                ->where('last_activity', '<', $this->expiredBefore()))
            ->orWhere(fn (Builder $tokens): Builder => $tokens
                ->whereNotNull('token_hash')
                ->where(fn (Builder $ended): Builder => $ended
                    ->when($idleBefore !== null, fn (Builder $idle): Builder => $idle->where('last_activity', '<', $idleBefore))
                    ->orWhere(fn (Builder $expired): Builder => $expired
                        ->whereNotNull('expires_at')
                        ->where('expires_at', '<=', Date::now()))));
    }

    protected function expiredBefore(): int
    {
        return Date::now()
            ->subMinutes(AuthConfig::sessionLifetimeInMinutes())
            ->getTimestamp();
    }

    protected function tokenIdleBefore(): ?int
    {
        $days = AuthConfig::nullableInteger('tokens.idle_expiry_in_days');

        return $days === null ? null : Date::now()
            ->subDays($days)
            ->getTimestamp();
    }

    protected function sessionKey(): string
    {
        return CurrentGuard::deviceSessionKey();
    }

    protected function pruneBatchSize(): int
    {
        return 500;
    }
}
