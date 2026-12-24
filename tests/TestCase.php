<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests;

use Haztakki\Auth\AuthServiceProvider;
use Haztakki\Auth\Testing\InteractsWithAuth;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Foundation\Application;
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
     * @var array<string, mixed>
     */
    protected array $bootSettings = [];

    // A provider reads some settings only while it boots, so a test
    // changing one boots the application again with it in place.
    /**
     * @param  array<string, mixed>  $settings
     */
    public function bootWith(array $settings): void
    {
        $this->bootSettings = $settings;

        $this->refreshApplication();
    }

    // Testbench leaves these parameters untyped, so only mixed can type them.
    /**
     * @return list<class-string>
     */
    protected function getPackageProviders(mixed $application): array
    {
        return [
            SqidsServiceProvider::class,
            PasskeysServiceProvider::class,
            AuthServiceProvider::class,
        ];
    }

    /**
     * @param  Application  $application
     */
    protected function defineEnvironment(mixed $application): void
    {
        $application->make(Repository::class)->set([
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

        $application->make(Repository::class)->set($this->bootSettings);
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/Fixtures/database/migrations');

        $this->loadMigrationsFrom(dirname(__DIR__).'/database/migrations');
    }

    protected function defineRoutes(mixed $router): void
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
