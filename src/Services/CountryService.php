<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Support\RequestDetails;
use Illuminate\Container\Attributes\Scoped;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Throwable;

#[Scoped]
class CountryService
{
    /**
     * @var array<string, string|null>
     */
    protected array $codes = [];

    public function countryCode(?string $ip): ?string
    {
        $ip = RequestDetails::unmapped($ip);

        if (! is_string($ip) || ! $this->isPublicIp($ip)) {
            return null;
        }

        $key = $this->lookupKey($ip);

        if (! array_key_exists($key, $this->codes)) {
            $this->codes[$key] = $this->rememberCountryCode($ip);
        }

        return $this->codes[$key];
    }

    protected function isPublicIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    protected function lookupKey(string $ip): string
    {
        return ($this->baseUrl() ?? '').'|'.$ip;
    }

    protected function baseUrl(): ?string
    {
        return AuthConfiguration::nullableString('countries.url');
    }

    protected function rememberCountryCode(string $ip): ?string
    {
        $cached = Cache::get($this->cacheKey($ip));

        if (is_array($cached) && array_key_exists('code', $cached)) {
            return $this->validCountryCode($cached['code']);
        }

        $code = $this->fetchCountryCode($ip);

        Cache::put($this->cacheKey($ip), [
            'code' => $code,
        ], $this->cacheExpiry($code));

        return $code;
    }

    protected function cacheKey(string $ip): string
    {
        return AuthConfiguration::string('countries.cache_prefix').'.'.hash('sha256', $this->lookupKey($ip));
    }

    protected function validCountryCode(mixed $code): ?string
    {
        if (! is_string($code) || Str::length($code) !== 2) {
            return null;
        }

        return Str::upper($code);
    }

    protected function fetchCountryCode(string $ip): ?string
    {
        $response = $this->lookUp($ip);

        if (! $response instanceof Response || ! $response->successful()) {
            return null;
        }

        return $this->validCountryCode($response->json('countryCode'));
    }

    protected function lookUp(string $ip): ?Response
    {
        $baseUrl = $this->baseUrl();

        if ($baseUrl === null) {
            return null;
        }

        try {
            return Http::timeout(AuthConfiguration::integer('countries.timeout_in_seconds'))
                ->acceptJson()
                ->get(rtrim($baseUrl, '/').'/ip/'.$ip);
        } catch (Throwable) {
            return null;
        }
    }

    protected function cacheExpiry(?string $code): CarbonInterface
    {
        return Date::now()->addMinutes(AuthConfiguration::integer($code === null ? 'countries.miss_cache_lifetime_in_minutes' : 'countries.cache_lifetime_in_minutes'));
    }
}
