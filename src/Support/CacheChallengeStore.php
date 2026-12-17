<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Contracts\ChallengeStore;
use Illuminate\Support\Facades\Cache;
use SensitiveParameter;

/**
 * Keeps application sign-in challenges in the cache, under an HMAC of the challenge, so the cache never holds one an application could use.
 */
class CacheChallengeStore implements ChallengeStore
{
    public function start(array $data, int $expiresInSeconds): string
    {
        $challenge = TokenString::generate('c');

        Cache::put($this->key($challenge), $data, $expiresInSeconds);

        return $challenge;
    }

    public function find(#[SensitiveParameter] string $challenge): ?array
    {
        if (! TokenString::isWellFormed($challenge, 'c')) {
            return null;
        }

        $data = Cache::get($this->key($challenge));

        return is_array($data) ? $data : null;
    }

    public function failed(#[SensitiveParameter] string $challenge): int
    {
        $key = $this->key($challenge).'.failures';

        Cache::add($key, 0, AuthConfig::integer('sign_in.challenge_expiry_in_minutes') * 60);

        return (int) Cache::increment($key);
    }

    public function claim(#[SensitiveParameter] string $challenge): bool
    {
        return Cache::add($this->key($challenge).'.claimed', true, AuthConfig::integer('sign_in.challenge_expiry_in_minutes') * 60);
    }

    public function forget(#[SensitiveParameter] string $challenge): void
    {
        Cache::forget($this->key($challenge));
        Cache::forget($this->key($challenge).'.failures');
    }

    protected function key(#[SensitiveParameter] string $challenge): string
    {
        return AuthConfig::string('sign_in.cache_prefix').'.client-challenge.'.TokenKeys::hash($challenge, TokenKeys::CHALLENGES);
    }
}
