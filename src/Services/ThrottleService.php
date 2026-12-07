<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\RequestDetails;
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
            throw Errors::on($field, $message ?? 'Too many attempts. Please try again in :seconds seconds.', [
                'seconds' => RateLimiter::availableIn($cacheKey),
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
        return AuthConfig::integer('throttle.limiters.' . $limiter . '.decay_in_seconds');
    }

    protected function cacheKey(string $limiter, string $key): string
    {
        return AuthConfig::string('throttle.cache_prefix') . '.' . $limiter . '.' . hash('sha256', $key);
    }
}
