<?php

declare(strict_types=1);

use Haztakki\Auth\AuthServiceProvider;
use Haztakki\Auth\Identifiers\KeyIdentifier;
use Haztakki\Auth\Identifiers\SqidIdentifier;
use Haztakki\Auth\Identifiers\UlidIdentifier;
use Haztakki\Auth\Identifiers\UuidIdentifier;
use Haztakki\Auth\Tests\Fixtures\PublicIdIdentifier;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;

// These tests build tables under other names, which MySQL commits at once, so
// the transaction around each test can't remove them. They're dropped here,
// and the configured table names are put back for the tests that follow.
afterEach(function (): void {
    Schema::dropIfExists('other_passkeys');

    Schema::dropIfExists('other_device_sessions');

    Schema::dropIfExists('bare_users');

    Schema::dropIfExists('before_device_sessions');

    Schema::dropIfExists('after_device_sessions');

    Schema::dropIfExists('before_users');

    Schema::dropIfExists('after_users');

    Config::set('haztakki-auth.tables.users', 'users');

    Config::set('haztakki-auth.tables.device_sessions', 'device_sessions');

    Config::set('haztakki-auth.tables.passkeys', 'passkeys');
});

it('adds Auth\'s columns and no identifier column in the users migrations', function (): void {
    Config::set('haztakki-auth.tables.users', 'bare_users');

    Schema::create('bare_users', function (Blueprint $table): void {
        $table->id();
    });

    runMigrations('*_column_to_users_table.php');

    expect(Schema::hasColumns('bare_users', ['pending_email', 'phone', 'two_factor_secret', 'deletion_scheduled_at']))
        ->toBeTrue()
        ->and(Schema::hasColumn('bare_users', 'ulid'))
        ->toBeFalse()
        ->and(Schema::hasColumn('bare_users', 'uuid'))
        ->toBeFalse();
});

it('adds the configured identifier\'s column in the device and passkey migrations', function (string $identifier, array $columns): void {
    Config::set('haztakki-auth.identifier', $identifier);

    Config::set('haztakki-auth.tables.device_sessions', 'other_device_sessions');

    Config::set('haztakki-auth.tables.passkeys', 'other_passkeys');

    (require dirname(__DIR__, 2).'/database/migrations/2026_11_01_000015_create_device_sessions_table.php')->up();

    (require dirname(__DIR__, 2).'/database/migrations/2026_11_01_000018_create_passkeys_table.php')->up();

    foreach (['other_device_sessions', 'other_passkeys'] as $table) {
        expect(array_values(array_intersect(Schema::getColumnListing($table), ['ulid', 'uuid', 'public_id'])))
            ->toBe($columns);
    }
})
    ->with([
        'ulid' => [UlidIdentifier::class, ['ulid']],
        'uuid' => [UuidIdentifier::class, ['uuid']],
        'custom' => [PublicIdIdentifier::class, ['public_id']],
        'key' => [KeyIdentifier::class, []],
        'sqid' => [SqidIdentifier::class, []],
    ]);

// 0.5 split the users and device_sessions migrations into one change each,
// which must build the tables 0.4's two built, kept in tests/Fixtures.
it('builds the same tables with the split migrations as the ones they replaced', function (): void {
    foreach (['before', 'after'] as $when) {
        Config::set('haztakki-auth.tables.users', "{$when}_users");

        Config::set('haztakki-auth.tables.device_sessions', "{$when}_device_sessions");

        Schema::create("{$when}_users", function (Blueprint $table): void {
            $table->id();
        });

        (require dirname(__DIR__, 2).'/database/migrations/2026_11_01_000015_create_device_sessions_table.php')->up();

        if ($when === 'before') {
            (require dirname(__DIR__).'/Fixtures/upgrade/database/migrations/add_auth_columns_to_users_table.php')->up();

            (require dirname(__DIR__).'/Fixtures/upgrade/database/migrations/add_tokens_to_device_sessions_table.php')->up();
        } else {
            runMigrations('2026_11_*_column_to_users_table.php');

            runMigrations('2026_12_01_*.php');
        }
    }

    expect(tableShape('after_users', 'after'))
        ->toBe(tableShape('before_users', 'before'))
        ->and(tableShape('after_device_sessions', 'after'))
        ->toBe(tableShape('before_device_sessions', 'before'))
        ->and(Schema::hasColumns('after_users', ['phone', 'deletion_scheduled_at']))
        ->toBeTrue()
        ->and(Schema::hasColumns('after_device_sessions', ['token_hash', 'created_at']))
        ->toBeTrue();
});

function runMigrations(string $pattern): void
{
    collect(File::glob(dirname(__DIR__, 2).'/database/migrations/'.$pattern))
        ->sort()
        ->each(function (string $path): void {
            (require $path)->up();
        });
}

/**
 * @return array<string, mixed>
 */
function tableShape(string $table, string $prefix): array
{
    $indexes = collect(Schema::getIndexes($table))
        ->sortBy('name')
        ->values()
        ->all();

    $shape = [
        'columns' => Schema::getColumns($table),
        'indexes' => $indexes,
    ];

    // Index names and defaults hold the table's name, so it's taken out to compare two tables.
    return json_decode(str_replace($prefix.'_', '', (string) json_encode($shape)), true);
}

it('publishes only the migrations the application doesn\'t have, whatever their dates', function (): void {
    // A folder of its own, as tests running at the same time share the application's.
    $directory = sys_get_temp_dir().'/publishing-'.Str::random();

    File::makeDirectory("{$directory}/migrations", recursive: true);

    App::useDatabasePath($directory);

    $published = fn (): array => File::glob("{$directory}/migrations/*.php");

    $publish = function () use ($published): array {
        // What earlier boots offered is kept for the whole process, which only a test boots twice in.
        ServiceProvider::$publishes = [];
        ServiceProvider::$publishGroups = [];

        App::register(AuthServiceProvider::class, force: true);

        Artisan::call('vendor:publish', ['--tag' => 'haztakki-auth-migrations']);

        return $published();
    };

    $names = fn (array $paths): array => array_map(fn (string $path): string => (string) preg_replace('/^[\d_]+/', '', basename($path)), $paths);

    try {
        $first = $publish();
        $second = $publish();

        File::delete($first[0]);

        $third = $publish();
    } finally {
        File::deleteDirectory($directory);
    }

    expect($names($first))
        ->toBe($names(File::glob(dirname(__DIR__, 2).'/database/migrations/*.php')))
        ->and($second)->toBe($first)
        ->and($names($third))->toEqualCanonicalizing($names($first));
});
