<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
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

    usersMigration('add_auth_columns_to_users_table')->up();

    $uuids = DB::table('users')->pluck('uuid');

    expect($uuids)->toHaveCount(2)
        ->each->toBeUuid()
        ->and($uuids->unique())->toHaveCount(2);
});

test('columns the users table already has are left alone', function () {
    usersMigration('add_auth_columns_to_users_table')->up();

    expect(Schema::hasColumns('users', ['uuid', 'pending_email', 'phone', 'two_factor_secret']))->toBeTrue();
});
