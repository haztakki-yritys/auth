<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests;

use Haztakki\Auth\AuthServiceProvider;
use Haztakki\Auth\Testing\InteractsWithAuth;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Route;
use Laravel\Passkeys\PasskeysServiceProvider;
use Orchestra\Testbench\TestCase as BaseTestCase;
use RedExplosion\Sqids\SqidsServiceProvider;

abstract class TestCase extends BaseTestCase
{
    use InteractsWithAuth;
    use RefreshDatabase;

    /**
     * Settings a test needs before the providers boot, applied by bootWith().
     *
     * @var array<string, mixed>
     */
    protected array $bootSettings = [];

    /**
     * Boots the application again with these settings, for what's only read while booting.
     *
     * @param  array<string, mixed>  $settings
     */
    public function bootWith(array $settings): void
    {
        $this->bootSettings = $settings;

        $this->refreshApplication();
    }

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
            'auth.guards.token' => [
                'driver' => 'haztakki-token',
                'provider' => 'users',
            ],
            // As on every real database, so rows the database removes with their user are tested too.
            'database.connections.testing.foreign_key_constraints' => true,
            'app.url' => 'https://example.test',
            'haztakki-auth.tokens.key' => 'base64:'.base64_encode(str_repeat("\x07", 32)),
        ]);

        $app->make(Repository::class)->set($this->bootSettings);
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/Fixtures/database');
        $this->loadMigrationsFrom(dirname(__DIR__).'/database/migrations');
    }

    protected function defineRoutes($router): void
    {
        foreach ([
            'login' => '/login',
            'profile.edit' => '/account/profile',
            'security.edit' => '/account/security',
            'password.request' => '/forgot-password',
            'password.reset' => '/reset-password/{token}',
            'password.confirm' => '/confirm-password',
            'identity.confirm' => '/confirm-identity',
            'verification.verify' => '/email/verify/{user}/{hash}',
            'email.change.confirm' => '/email/change/{user}',
            'account.reclaim' => '/account/reclaim/{user}',
        ] as $name => $uri) {
            Route::get($uri, fn (): string => $name)->name($name);
        }
    }
}
