<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\SignOutReason;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

class SignOutNoticeService
{
    public function record(string $sessionId, SignOutReason $reason, ?string $note = null): void
    {
        Cache::put($this->sessionKey($sessionId), [
            'reason' => $reason->value,
            'note' => $this->cleanNote($note),
        ], $this->expiresAt());
    }

    /**
     * The notice stays for as long as the session could, so a request that
     * was still running when the device was signed out can't bring the
     * session back. Each request with that session is signed out.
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

    public function storeNote(string $note): string
    {
        $token = Str::random(40);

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
        return $this->cachePrefix() . '.session.' . $sessionId;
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
        $minutes = Config::get('haztakki-auth.sign_out_notices.expire') ?? Config::get('session.lifetime');

        return Date::now()->addMinutes(is_numeric($minutes) ? (int) $minutes : 120);
    }

    /**
     * @param  array<mixed>  $stored
     */
    protected function storedReason(array $stored): ?SignOutReason
    {
        $reason = $stored['reason'] ?? null;

        return is_string($reason) ? SignOutReason::tryFrom($reason) : null;
    }

    protected function noteKey(string $token): string
    {
        return $this->cachePrefix() . '.note.' . $token;
    }

    /**
     * @phpstan-assert-if-true string $token
     */
    protected function isNoteToken(?string $token): bool
    {
        return is_string($token) && preg_match('/^[A-Za-z0-9]{40}$/', $token) === 1;
    }

    protected function cachePrefix(): string
    {
        return AuthConfig::string('sign_out_notices.cache_prefix');
    }
}
