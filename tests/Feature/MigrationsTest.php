<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Schema;

test('the users migration adds Auth\'s columns and no uuid', function () {
    expect(Schema::hasColumns('users', ['pending_email', 'phone', 'two_factor_secret', 'deletion_scheduled_at']))
        ->toBeTrue()
        ->and(Schema::hasColumn('users', 'uuid'))
        ->toBeFalse();
});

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
