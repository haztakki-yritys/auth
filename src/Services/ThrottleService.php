<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Exceptions\TooManyAttemptsException;
use Haztakki\Auth\Support\RequestDetails;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Request;

/**
 * @internal
 */
class ThrottleService
{
    public function hitSmsFromThisAddress(): void
    {
        $this->hit('sms_per_ip', RequestDetails::throttleAddress(Request::ip()), 'phone');
    }

    /**
     * @param  array<string, string>  $limiters
     */
    public function hitAll(array $limiters, string $field): void
    {
        foreach ($limiters as $limiter => $key) {
            $this->hit($limiter, $key, $field);
        }
    }

    /**
     * @param  array<string, string>  $limiters
     */
    public function clearAll(array $limiters): void
    {
        foreach ($limiters as $limiter => $key) {
            $this->clear($limiter, $key);
        }
    }

    public function hit(string $limiter, string $key, string $field, ?string $message = null): void
    {
        if (! $this->enabled()) {
            return;
        }

        $cacheKey = $this->cacheKey($limiter, $key);

        // Counted before comparing, so requests sent at once can't all slip under the limit.
        if (RateLimiter::hit($cacheKey, $this->decayInSeconds($limiter)) > $this->maxAttempts($limiter)) {
            $seconds = max(1, RateLimiter::availableIn($cacheKey));

            throw TooManyAttemptsException::after($seconds, $field, Lang::choice($message ?? 'Too many attempts. Please try again in :count second.|Too many attempts. Please try again in :count seconds.', $seconds));
        }
    }

    /**
     * Seconds until the limiter lets the key through again, or null when it may go ahead.
     */
    public function blockedFor(string $limiter, string $key): ?int
    {
        if (! $this->enabled()) {
            return null;
        }

        $cacheKey = $this->cacheKey($limiter, $key);

        return RateLimiter::tooManyAttempts($cacheKey, $this->maxAttempts($limiter)) ? max(1, RateLimiter::availableIn($cacheKey)) : null;
    }

    public function count(string $limiter, string $key): void
    {
        if ($this->enabled()) {
            RateLimiter::hit($this->cacheKey($limiter, $key), $this->decayInSeconds($limiter));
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
        return AuthConfig::integer('throttle.limiters.'.$limiter.'.max_attempts');
    }

    protected function decayInSeconds(string $limiter): int
    {
        return AuthConfig::integer('throttle.limiters.'.$limiter.'.decay_in_seconds');
    }

    protected function cacheKey(string $limiter, string $key): string
    {
        return AuthConfig::string('throttle.cache_prefix').'.'.$limiter.'.'.hash('sha256', $key);
    }
}
