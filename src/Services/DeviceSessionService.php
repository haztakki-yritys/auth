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
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\Strings;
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

        $this->query()
            ->updateOrCreate([
                'session_id' => $sessionId,
            ], [
                'user_id' => $user->getKey(),
                'ip_address' => RequestDetails::ip($ip),
                'user_agent' => RequestDetails::userAgent($userAgent),
                'last_activity' => Date::now()->getTimestamp(),
                ...$this->remembered(),
            ]);

        $this->pruneExpired($user);
    }

    /**
     * @internal
     */
    public function start(User $user, Request $request): void
    {
        if (! Feature::DeviceSessions->isEnabled() || ! $request->hasSession()) {
            return;
        }

        $owner = $this->ownerFor($user);

        if ($owner instanceof User) {
            $this->touch($owner, $request->session()->getId(), $request->ip(), $request->userAgent());
        }
    }

    /**
     * @internal
     */
    public function otherDevice(User $user, string $identifier, string $currentSessionId): ?DeviceSession
    {
        Feature::DeviceSessions->ensureEnabled();

        return $this->query()
            ->where('user_id', $user->getKey())
            ->where('session_id', '!=', $currentSessionId)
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

        Session::getHandler()->destroy($sessionId);

        $this->end($this->query()->where('session_id', $sessionId), DeviceSessionEndReason::SignedOutRemotely);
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

        return $this->query()->where('user_id', $user->getKey())->get();
    }

    /**
     * @internal
     *
     * @param  EloquentCollection<int, DeviceSession>  $sessions
     */
    public function destroyAndEnd(EloquentCollection $sessions, DeviceSessionEndReason $reason): void
    {
        foreach ($sessions as $deviceSession) {
            Session::getHandler()->destroy($deviceSession->session_id);
        }

        $this->endAll($sessions, $reason);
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
            ->where('last_activity', '>=', $this->expiredBefore())
            ->orderByDesc('last_activity')
            ->get();
    }

    /**
     * @internal
     *
     * @return Collection<int, DeviceSession>
     */
    public function others(User $user, ?string $except): Collection
    {
        Feature::DeviceSessions->ensureEnabled();

        return $this->query()
            ->where('user_id', $user->getKey())
            ->when(Strings::filled($except) !== null, fn (Builder $query): Builder => $query->where('session_id', '!=', $except))
            ->get();
    }

    /**
     * @internal
     */
    public function current(User $user, string $sessionId): ?DeviceSession
    {
        Feature::DeviceSessions->ensureEnabled();

        return $this->query()
            ->where('user_id', $user->getKey())
            ->where('session_id', $sessionId)
            ->first();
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
            ->where('last_activity', '<', $this->expiredBefore())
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
    protected function endAll(EloquentCollection $sessions, DeviceSessionEndReason $reason): void
    {
        if ($sessions->isEmpty()) {
            return;
        }

        $this->query()
            ->whereKey($sessions->modelKeys())
            ->delete();

        foreach ($sessions as $deviceSession) {
            DeviceSessionEnded::dispatch($deviceSession, $reason);
        }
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
            ->where('last_activity', '<', $this->expiredBefore()), DeviceSessionEndReason::Expired);
    }

    protected function expiredBefore(): int
    {
        return Date::now()
            ->subMinutes(AuthConfig::sessionLifetimeInMinutes())
            ->getTimestamp();
    }
}
