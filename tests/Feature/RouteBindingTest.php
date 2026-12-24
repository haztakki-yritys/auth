<?php

declare(strict_types=1);

use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Support\Facades\Route;

dataset('identifiers', [
    'id' => ['id', 'ulid'],
    'uuid' => ['uuid', 'ulid'],
    'ulid' => ['ulid', 'uuid'],
    'sqid' => ['sqid', 'ulid'],
]);

it('binds a user in a route by the configured identifier', function (string $identifier, string $unusedIdentifier): void {
    useIdentifier($identifier);

    Route::middleware(SubstituteBindings::class)
        ->get('/people/{user}', fn (User $user): string => (string) $user->getKey());

    $user = User::factory()
        ->create();

    $this->get('/people/'.$user->identifier())
        ->assertOk()
        ->assertSee((string) $user->getKey());

    $this->get('/people/'.$user->getAttribute($unusedIdentifier))
        ->assertNotFound();
})
    ->with('identifiers');

it('binds a device session in a route by the configured identifier', function (string $identifier, string $unusedIdentifier): void {
    useIdentifier($identifier);

    Route::middleware(SubstituteBindings::class)
        ->get('/devices/{deviceSession}', fn (DeviceSession $deviceSession): string => (string) $deviceSession->getKey());

    $deviceSession = DeviceSession::factory()
        ->create();

    $this->get('/devices/'.$deviceSession->identifier())
        ->assertOk()
        ->assertSee((string) $deviceSession->getKey());

    $this->get('/devices/'.$deviceSession->getAttribute($unusedIdentifier))
        ->assertNotFound();
})
    ->with('identifiers');

it('binds a passkey in a route by the configured identifier', function (string $identifier, string $unusedIdentifier): void {
    useIdentifier($identifier);

    Route::middleware(SubstituteBindings::class)
        ->get('/passkeys/{passkey}', fn (Passkey $passkey): string => (string) $passkey->getKey());

    $passkey = Passkey::factory()
        ->create();

    $this->get('/passkeys/'.$passkey->identifier())
        ->assertOk()
        ->assertSee((string) $passkey->getKey());

    $this->get('/passkeys/'.$passkey->getAttribute($unusedIdentifier))
        ->assertNotFound();
})
    ->with('identifiers');

it('still binds a route that names the configured identifier as its key', function (string $identifier): void {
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

it('binds a device as a scoped child of its user', function (string $identifier): void {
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
