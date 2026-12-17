<?php

declare(strict_types=1);

use Haztakki\Auth\Identifiers\KeyIdentifier;
use Haztakki\Auth\Identifiers\SqidIdentifier;
use Haztakki\Auth\Identifiers\UlidIdentifier;
use Haztakki\Auth\Identifiers\UuidIdentifier;
use Haztakki\Auth\Tests\Fixtures\PublicIdIdentifier;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Schema;

// Testbench rolls the migrations back after each test, by the
// tables configured then, so the real ones are put back first.
afterEach(function (): void {
    Schema::dropIfExists('other_passkeys');
    Schema::dropIfExists('other_device_sessions');
    Schema::dropIfExists('bare_users');

    Config::set('haztakki-auth.tables.users', 'users');
    Config::set('haztakki-auth.tables.device_sessions', 'device_sessions');
    Config::set('haztakki-auth.tables.passkeys', 'passkeys');
});

test('the users migration adds Auth\'s columns and no identifier column', function () {
    Config::set('haztakki-auth.tables.users', 'bare_users');

    Schema::create('bare_users', function (Blueprint $table): void {
        $table->id();
    });

    (require dirname(__DIR__, 2).'/database/migrations/2026_11_01_000001_add_auth_columns_to_users_table.php')->up();

    expect(Schema::hasColumns('bare_users', ['pending_email', 'phone', 'two_factor_secret', 'deletion_scheduled_at']))
        ->toBeTrue()
        ->and(Schema::hasColumn('bare_users', 'ulid'))
        ->toBeFalse()
        ->and(Schema::hasColumn('bare_users', 'uuid'))
        ->toBeFalse();
});

test('the device and passkey migrations add the configured identifier\'s column', function (string $identifier, array $columns) {
    Config::set('haztakki-auth.identifier', $identifier);
    Config::set('haztakki-auth.tables.device_sessions', 'other_device_sessions');
    Config::set('haztakki-auth.tables.passkeys', 'other_passkeys');

    (require dirname(__DIR__, 2).'/database/migrations/2026_11_01_000002_create_device_sessions_table.php')->up();
    (require dirname(__DIR__, 2).'/database/migrations/2026_11_01_000005_create_passkeys_table.php')->up();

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

test('every migration rolls back completely and runs again', function () {
    $migrations = collect(File::files(dirname(__DIR__, 2).'/database/migrations'))
        ->sortBy(fn (SplFileInfo $file): string => $file->getFilename())
        ->map(fn (SplFileInfo $file): Migration => require $file->getPathname())
        ->values();

    $migrations->reverse()->each(fn (Migration $migration) => $migration->down());

    expect(Schema::hasTable('device_sessions'))
        ->toBeFalse()
        ->and(Schema::hasTable('passkeys'))
        ->toBeFalse()
        ->and(Schema::hasColumn('users', 'phone'))
        ->toBeFalse()
        ->and(Schema::hasColumn('users', 'invited_at'))
        ->toBeFalse();

    $migrations->each(fn (Migration $migration) => $migration->up());

    expect(Schema::hasTable('passkeys'))
        ->toBeTrue()
        ->and(Schema::hasColumns('users', ['phone', 'invited_at']))
        ->toBeTrue();
});
