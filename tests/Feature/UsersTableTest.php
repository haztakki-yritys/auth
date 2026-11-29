<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Schema;

function usersMigration(string $name): Migration
{
    return require dirname(__DIR__, 2) . '/database/migrations/' . $name . '.php';
}

test('existing users are each given a UUID', function () {
    Schema::table('users', function (Blueprint $table): void {
        $table->dropUnique(['uuid']);
    });
    Schema::table('users', function (Blueprint $table): void {
        $table->dropColumn('uuid');
    });

    DB::table('users')->insert([
        ['name' => 'Ada', 'email' => 'ada@example.com', 'password' => 'hash'],
        ['name' => 'Grace', 'email' => 'grace@example.com', 'password' => 'hash'],
    ]);

    usersMigration('2026_11_01_000001_add_auth_columns_to_users_table')->up();

    $uuids = DB::table('users')->pluck('uuid');

    expect($uuids)->toHaveCount(2)
        ->each->toBeUuid()
        ->and($uuids->unique())->toHaveCount(2);
});

test('columns the users table already has are left alone', function () {
    usersMigration('2026_11_01_000001_add_auth_columns_to_users_table')->up();

    expect(Schema::hasColumns('users', ['uuid', 'pending_email', 'phone', 'two_factor_secret']))->toBeTrue();
});

test('every migration rolls back and runs again', function () {
    $migrations = collect(File::files(dirname(__DIR__, 2) . '/database/migrations'))
        ->sortBy(fn (SplFileInfo $file): string => $file->getFilename())
        ->map(fn (SplFileInfo $file): Migration => require $file->getPathname())
        ->values();

    $migrations->reverse()->each(fn (Migration $migration) => $migration->down());

    expect(Schema::hasTable('device_sessions'))->toBeFalse()
        ->and(Schema::hasTable('passkeys'))->toBeFalse()
        ->and(Schema::hasColumns('users', ['uuid', 'phone', 'two_factor_secret']))->toBeFalse();

    $migrations->each(fn (Migration $migration) => $migration->up());

    expect(Schema::hasTable('passkeys'))->toBeTrue()
        ->and(Schema::hasColumns('users', ['uuid', 'phone', 'two_factor_secret']))->toBeTrue();
});

test('a passkeys table from laravel/passkeys is kept and gains a uuid', function () {
    Schema::drop('passkeys');
    Schema::create('passkeys', function (Blueprint $table): void {
        $table->id();
        $table->foreignId('user_id');
        $table->string('name');
        $table->string('credential_id')->unique();
        $table->json('credential');
        $table->timestamp('last_used_at')->nullable();
        $table->timestamps();
    });
    DB::table('passkeys')->insert([
        'user_id' => 1,
        'name' => 'Laptop',
        'credential_id' => 'credential',
        'credential' => '{}',
    ]);

    usersMigration('2026_11_01_000005_create_passkeys_table')->up();

    expect(DB::table('passkeys')->value('uuid'))->toBeUuid();
});
