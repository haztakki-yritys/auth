<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests;

use Haztakki\Auth\AuthServiceProvider;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Route;
use Laravel\Passkeys\PasskeysServiceProvider;
use Orchestra\Testbench\TestCase as BaseTestCase;
use RedExplosion\Sqids\SqidsServiceProvider;

abstract class TestCase extends BaseTestCase
{
    use RefreshDatabase;

    /**
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [
            SqidsServiceProvider::class,
            PasskeysServiceProvider::class,
            AuthServiceProvider::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        $app->make(Repository::class)->set([
            'auth.providers.users.model' => User::class,
            'app.url' => 'https://example.test',
        ]);
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__ . '/Fixtures/database');
        $this->loadMigrationsFrom(dirname(__DIR__) . '/database/migrations');
        $this->loadMigrationsFrom(dirname(__DIR__) . '/vendor/laravel/passkeys/database/migrations');
    }

    protected function defineRoutes($router): void
    {
        foreach ([
            'login' => '/login',
            'profile.edit' => '/account/profile',
            'security.edit' => '/account/security',
            'password.request' => '/forgot-password',
            'password.reset' => '/reset-password/{token}',
            'verification.verify' => '/email/verify/{user}/{hash}',
            'email.change.confirm' => '/email/change/{user}',
            'email.change.undo' => '/email/undo/{user}',
        ] as $name => $uri) {
            Route::get($uri, fn (): string => $name)->name($name);
        }
    }
}
