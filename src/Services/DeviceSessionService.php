<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\DeviceSessionsEnding;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Session;

class DeviceSessionService
{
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
                'ip_address' => $this->address($ip),
                'user_agent' => $this->agent($userAgent),
                'last_activity' => Date::now()->getTimestamp(),
            ]);

        $this->pruneExpired($user);
    }

    /**
     * Records the session straight after signing in, so signing out other
     * devices or resetting the password reaches it before its next
     * request. It does nothing when device sessions are off.
     */
    public function start(User $user, Request $request): void
    {
        if (! Feature::DeviceSessions->isEnabled() || ! $request->hasSession()) {
            return;
        }

        $this->touch($user, $request->session()->getId(), $request->ip(), $request->userAgent());
    }

    /**
     * Ends a session from somewhere else, such as the Devices list or a
     * password change.
     */
    public function forget(string $sessionId): void
    {
        Feature::DeviceSessions->ensureEnabled();

        Session::getHandler()->destroy($sessionId);

        $this->end($this->query()->where('session_id', $sessionId), signedOutHere: false);
    }

    /**
     * Ends the session the person is signing out of themselves.
     */
    public function release(User $user, string $sessionId): void
    {
        Feature::DeviceSessions->ensureEnabled();

        if ($sessionId === '') {
            return;
        }

        $this->end($this->query()
            ->where('session_id', $sessionId)
            ->where('user_id', $user->getKey()), signedOutHere: true);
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
     * @return Collection<int, DeviceSession>
     */
    public function others(User $user, ?string $except): Collection
    {
        Feature::DeviceSessions->ensureEnabled();

        return $this->query()
            ->where('user_id', $user->getKey())
            ->when(is_string($except) && $except !== '', fn (Builder $query): Builder => $query->where('session_id', '!=', $except))
            ->get();
    }

    /**
     * The device the person is using now, so a page can tell whether a
     * sign-out broadcast is about it.
     */
    public function current(User $user, string $sessionId): ?DeviceSession
    {
        Feature::DeviceSessions->ensureEnabled();

        return $this->query()
            ->where('user_id', $user->getKey())
            ->where('session_id', $sessionId)
            ->first();
    }

    public function refreshAfterSeconds(): int
    {
        return AuthConfig::integer('device_sessions.refresh_after');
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
    protected function end(Builder $sessions, bool $signedOutHere): void
    {
        $ending = $sessions->get();

        if ($ending->isEmpty()) {
            return;
        }

        Event::dispatch(new DeviceSessionsEnding($ending, $signedOutHere));

        $this->query()
            ->whereKey($ending->modelKeys())
            ->delete();
    }

    protected function isRecentlyTouched(User $user, string $sessionId): bool
    {
        $session = $this->query()
            ->where('session_id', $sessionId)
            ->first();

        return $session instanceof DeviceSession
            && $session->isFor($user)
            && $this->secondsSince($session->last_activity) < $this->refreshAfterSeconds();
    }

    protected function secondsSince(int $timestamp): int
    {
        return Date::now()->getTimestamp() - $timestamp;
    }

    protected function address(?string $ip): ?string
    {
        if (! is_string($ip) || $ip === '') {
            return null;
        }

        return mb_substr($ip, 0, 45);
    }

    protected function agent(?string $userAgent): ?string
    {
        if (! is_string($userAgent) || $userAgent === '') {
            return null;
        }

        $agent = mb_substr(mb_convert_encoding($userAgent, 'UTF-8'), 0, 500);

        return $agent !== '' ? $agent : null;
    }

    protected function pruneExpired(User $user): void
    {
        $this->query()
            ->where('user_id', $user->getKey())
            ->where('last_activity', '<', $this->expiredBefore())
            ->delete();
    }

    protected function expiredBefore(): int
    {
        return Date::now()
            ->subMinutes(Config::integer('session.lifetime'))
            ->getTimestamp();
    }
}
