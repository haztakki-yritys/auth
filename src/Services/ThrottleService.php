<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Validation\ValidationException;

/**
 * Limits guesses and emails per limiter in the "throttle" config. Keys are
 * hashed, so no email address, phone number or IP address is stored in
 * the cache.
 */
class ThrottleService
{
    /**
     * Counts an attempt, and refuses it once the limit is passed. The count
     * goes up before it is compared, so requests sent at once cannot all
     * slip under the limit.
     *
     * @throws ValidationException
     */
    public function hit(string $limiter, string $key, string $field): void
    {
        if (! $this->enabled()) {
            return;
        }

        $cacheKey = $this->cacheKey($limiter, $key);

        if (RateLimiter::hit($cacheKey, $this->decayInSeconds($limiter)) > $this->maxAttempts($limiter)) {
            throw ValidationException::withMessages([
                $field => Lang::get('Too many attempts. Please try again in :seconds seconds.', [
                    'seconds' => RateLimiter::availableIn($cacheKey),
                ]),
            ]);
        }
    }

    public function clear(string $limiter, string $key): void
    {
        RateLimiter::clear($this->cacheKey($limiter, $key));
    }

    protected function enabled(): bool
    {
        return AuthConfig::boolean('throttle.enabled');
    }

    protected function maxAttempts(string $limiter): int
    {
        return AuthConfig::integer('throttle.limiters.' . $limiter . '.max_attempts');
    }

    protected function decayInSeconds(string $limiter): int
    {
        return AuthConfig::integer('throttle.limiters.' . $limiter . '.decay');
    }

    private function cacheKey(string $limiter, string $key): string
    {
        return AuthConfig::string('throttle.cache_prefix') . '.' . $limiter . '.' . hash('sha256', $key);
    }
}
