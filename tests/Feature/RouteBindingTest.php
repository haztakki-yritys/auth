<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;

dataset('identifiers', [
    'id' => ['id', 'ulid'],
    'uuid' => ['uuid', 'ulid'],
    'ulid' => ['ulid', 'uuid'],
    'sqid' => ['sqid', 'ulid'],
]);

test('a user is bound in a route by the configured identifier', function (string $identifier, string $other) {
    useIdentifier($identifier);

    Route::middleware(SubstituteBindings::class)
        ->get('/people/{user}', fn (User $user): string => (string) $user->getKey());

    $user = User::factory()
        ->create();

    $this->get('/people/'.$user->identifier())
        ->assertOk()
        ->assertSee((string) $user->getKey());

    $this->get('/people/'.$user->getAttribute($other))
        ->assertNotFound();
})
    ->with('identifiers');

test('a device session is bound in a route by the configured identifier', function (string $identifier, string $other) {
    useIdentifier($identifier);

    Route::middleware(SubstituteBindings::class)
        ->get('/devices/{deviceSession}', fn (DeviceSession $deviceSession): string => (string) $deviceSession->getKey());

    $deviceSession = DeviceSession::factory()
        ->create();

    $this->get('/devices/'.$deviceSession->identifier())
        ->assertOk()
        ->assertSee((string) $deviceSession->getKey());

    $this->get('/devices/'.$deviceSession->getAttribute($other))
        ->assertNotFound();
})
    ->with('identifiers');

test('a passkey is bound in a route by the configured identifier', function (string $identifier, string $other) {
    useIdentifier($identifier);

    Route::middleware(SubstituteBindings::class)
        ->get('/passkeys/{passkey}', fn (Passkey $passkey): string => (string) $passkey->getKey());

    $user = User::factory()
        ->create();

    $id = DB::table(AuthConfig::table('passkeys'))->insertGetId([
        'ulid' => (string) Str::ulid(),
        'uuid' => (string) Str::uuid7(),
        'user_id' => $user->getKey(),
        'name' => 'Laptop',
        'credential_id' => Str::random(32),
        'credential' => '{}',
        'created_at' => Date::now(),
        'updated_at' => Date::now(),
    ]);

    $passkey = Passkey::query()->findOrFail($id);

    $this->get('/passkeys/'.$passkey->identifier())
        ->assertOk()
        ->assertSee((string) $id);

    $this->get('/passkeys/'.$passkey->getAttribute($other))
        ->assertNotFound();
})
    ->with('identifiers');

test('a route that names the configured identifier as its key still binds', function (string $identifier) {
    useIdentifier($identifier);

    Route::middleware(SubstituteBindings::class)
        ->get('/people/{user:'.$identifier.'}', fn (User $user): string => (string) $user->getKey());

    $user = User::factory()
        ->create();

    $this->get('/people/'.$user->identifier())
        ->assertOk()
        ->assertSee((string) $user->getKey());
})
    ->with([
        'id',
        'uuid',
        'ulid',
        'sqid',
    ]);

test('a device is bound as a scoped child of its user', function (string $identifier) {
    useIdentifier($identifier);

    Route::middleware(SubstituteBindings::class)
        ->get('/people/{user}/devices/{deviceSession}', fn (User $user, DeviceSession $deviceSession): string => (string) $deviceSession->getKey())
        ->scopeBindings();

    $deviceSession = DeviceSession::factory()
        ->create();

    $someoneElse = User::factory()
        ->create();

    $this->get('/people/'.$deviceSession->user->identifier().'/devices/'.$deviceSession->identifier())
        ->assertOk()
        ->assertSee((string) $deviceSession->getKey());

    $this->get('/people/'.$someoneElse->identifier().'/devices/'.$deviceSession->identifier())
        ->assertNotFound();
})
    ->with([
        'id',
        'uuid',
        'ulid',
        'sqid',
    ]);
