<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use DateTimeInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Illuminate\Routing\UrlGenerator;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use LogicException;

/**
 * @internal
 */
class EmailUrl
{
    /**
     * @param  array<string, mixed>  $parameters
     */
    public static function route(string $name, array $parameters = []): string
    {
        return static::generator()->route(AuthConfig::routeName($name), $parameters);
    }

    /**
     * @param  array<string, mixed>  $parameters
     */
    public static function signed(string $name, User $user, DateTimeInterface $expiresAt, array $parameters = []): string
    {
        return static::generator()->temporarySignedRoute(AuthConfig::routeName($name), $expiresAt, [
            'user' => $user->identifier(),
            ...$parameters,
        ]);
    }

    public static function appUrl(): string
    {
        $appUrl = rtrim(Config::string('app.url'), '/');

        if ($appUrl === '') {
            throw new LogicException('Set APP_URL, since links in Auth\'s emails are built from it.');
        }

        return str_contains($appUrl, '://') ? $appUrl : 'https://' . $appUrl;
    }

    protected static function generator(): UrlGenerator
    {
        $appUrl = static::appUrl();
        $generator = clone App::make(UrlGenerator::class);

        $generator->setRequest($generator->getRequest());
        $generator->forceRootUrl($appUrl);
        $generator->forceScheme((string) parse_url($appUrl, PHP_URL_SCHEME));

        return $generator;
    }
}
