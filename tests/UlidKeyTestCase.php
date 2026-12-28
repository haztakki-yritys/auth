<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests;

use Haztakki\Auth\Identifiers\KeyIdentifier;
use Haztakki\Auth\Tests\Fixtures\Ulid;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Foundation\Testing\RefreshDatabaseState;

// Every table has a ULID for its id here, as in an application that changed the published migrations.
abstract class UlidKeyTestCase extends TestCase
{
    // A database on a server keeps its tables between tests, and the other tests' have integer keys.
    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        RefreshDatabaseState::$migrated = false;
    }

    public static function tearDownAfterClass(): void
    {
        RefreshDatabaseState::$migrated = false;

        parent::tearDownAfterClass();
    }

    protected function defineEnvironment(mixed $application): void
    {
        parent::defineEnvironment($application);

        $application->make(Repository::class)->set([
            'auth.providers.users.model' => Ulid\User::class,
            'haztakki-auth.identifier' => KeyIdentifier::class,
            'haztakki-auth.models.device_session' => Ulid\DeviceSession::class,
            'haztakki-auth.models.one_time_code' => Ulid\OneTimeCode::class,
            'haztakki-auth.models.passkey' => Ulid\Passkey::class,
            'haztakki-auth.models.reclaimable_email' => Ulid\ReclaimableEmail::class,
            'haztakki-auth.models.recognised_device' => Ulid\RecognisedDevice::class,
            'haztakki-auth.models.security_event' => Ulid\SecurityEvent::class,
            'haztakki-auth.models.social_account' => Ulid\SocialAccount::class,
        ]);
    }

    protected function defineDatabaseMigrations(): void
    {
        $files = new Filesystem;
        $directory = sys_get_temp_dir().'/haztakki-auth-ulid-migrations-'.getmypid();

        $files->ensureDirectoryExists($directory);

        foreach ([__DIR__.'/Fixtures/database/migrations', dirname(__DIR__).'/database/migrations'] as $source) {
            foreach ($files->files($source) as $file) {
                $files->put($directory.'/'.$file->getFilename(), str_replace('$table->id();', "\$table->ulid('id')->primary();", $file->getContents()));
            }
        }

        $this->beforeApplicationDestroyed(fn (): bool => $files->deleteDirectory($directory));

        $this->loadMigrationsFrom($directory);
    }
}
