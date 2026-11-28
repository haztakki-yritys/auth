<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\SignOutReason;
use Illuminate\Support\Facades\Cache;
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
     * @return array{reason: SignOutReason, note: string|null}|null
     */
    public function pullForSession(string $sessionId): ?array
    {
        $stored = Cache::pull($this->sessionKey($sessionId));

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
        return Date::now()->addMinutes(AuthConfig::integer('sign_out_notices.expire'));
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
