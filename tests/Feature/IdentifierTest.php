<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Events\SignOutBroadcast;
use Haztakki\Auth\Http\Controllers\VerifyEmailController;
use Haztakki\Auth\Identifiers\KeyIdentifier;
use Haztakki\Auth\Identifiers\SqidIdentifier;
use Haztakki\Auth\Identifiers\UlidIdentifier;
use Haztakki\Auth\Identifiers\UuidIdentifier;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Services\AuthEmailService;
use Haztakki\Auth\Tests\Fixtures\PublicIdIdentifier;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;
use Illuminate\Support\Str;

dataset('models', [
    'user',
    'device',
    'passkey',
]);

function createModel(string $kind): User|DeviceSession|Passkey
{
    return match ($kind) {
        'user' => User::factory()->create(),
        'device' => DeviceSession::factory()->create(),
        'passkey' => createPasskey(),
    };
}

function createPasskey(): Passkey
{
    return Passkey::query()->forceCreate([
        'user_id' => User::factory()->create()->getKey(),
        'name' => 'Laptop',
        'credential_id' => Str::random(32),
        'credential' => [],
    ]);
}

test('ULIDs are the default identifier', function () {
    expect((require dirname(__DIR__, 2).'/config/haztakki-auth.php')['identifier'])
        ->toBe(UlidIdentifier::class);
});

test('a column identifier fills its own column as the model is created', function (string $identifier, string $column, Closure $isValid, string $kind) {
    Config::set('haztakki-auth.identifier', $identifier);

    $first = createModel($kind);
    $second = createModel($kind);

    expect($isValid($first->getAttribute($column)))
        ->toBeTrue()
        ->and($first->getAttribute($column))
        ->not->toBe($second->getAttribute($column))
        ->and($first->identifier())
        ->toBe($first->getAttribute($column));
})
    ->with([
        'ulid' => [UlidIdentifier::class, 'ulid', Str::isUlid(...)],
        'uuid' => [UuidIdentifier::class, 'uuid', fn (mixed $value): bool => is_string($value) && Str::isUuid($value, 7)],
        'custom' => [PublicIdIdentifier::class, 'public_id', fn (mixed $value): bool => is_string($value) && str_starts_with($value, 'pub_')],
    ])
    ->with('models');

test('the key and sqid identifiers store nothing', function (string $identifier, string $kind) {
    Config::set('haztakki-auth.identifier', $identifier);

    $model = createModel($kind);

    expect($model->getAttribute('ulid'))
        ->toBeNull()
        ->and($model->getAttribute('uuid'))
        ->toBeNull();
})
    ->with([KeyIdentifier::class, SqidIdentifier::class])
    ->with('models');

test('a column identifier keeps the value a model is given', function () {
    $ulid = (string) Str::ulid();

    $user = User::factory()
        ->create(['ulid' => $ulid]);

    expect($user->identifier())->toBe($ulid);
});

test('a model is found by its ULID, and by nothing else', function (string $kind) {
    $model = createModel($kind);
    $class = $model::class;

    expect($model->identifier())
        ->toBe($model->getAttribute('ulid'))
        ->and($class::findByIdentifier($model->identifier())?->is($model))
        ->toBeTrue()
        ->and($class::query()->whereIdentifier($model->identifier())->sole()->is($model))
        ->toBeTrue()
        ->and($class::findByIdentifier((string) $model->getKey()))
        ->toBeNull()
        ->and($class::findByIdentifier(Str::lower($model->identifier()).'x'))
        ->toBeNull()
        ->and($class::findByIdentifier((string) Str::uuid7()))
        ->toBeNull()
        ->and($class::findByIdentifier(null))
        ->toBeNull();
})
    ->with('models');

test('a custom column identifier finds its model, and nothing else', function (string $kind) {
    Config::set('haztakki-auth.identifier', PublicIdIdentifier::class);

    $model = createModel($kind);
    $class = $model::class;

    expect($class::findByIdentifier($model->identifier())?->is($model))
        ->toBeTrue()
        ->and($class::findByIdentifier((string) $model->getKey()))
        ->toBeNull()
        ->and($class::findByIdentifier('pub_nonsense'))
        ->toBeNull();
})
    ->with('models');

test('models are bound in routes by their ULID', function () {
    Route::middleware(SubstituteBindings::class)
        ->get('/people/{user}/devices/{deviceSession}', fn (User $user, DeviceSession $deviceSession): string => (string) $deviceSession->getKey())
        ->scopeBindings()
        ->name('people.devices.show');

    Route::middleware(SubstituteBindings::class)
        ->get('/passkeys/{passkey}', fn (Passkey $passkey): string => (string) $passkey->getKey())
        ->name('passkeys.show');

    $deviceSession = DeviceSession::factory()
        ->create();

    $passkey = createPasskey();

    $url = URL::route('people.devices.show', [$deviceSession->user, $deviceSession], false);

    expect($url)->toBe('/people/'.$deviceSession->user->ulid.'/devices/'.$deviceSession->ulid);

    $this->get($url)
        ->assertOk()
        ->assertSee((string) $deviceSession->getKey());

    $this->get(URL::route('passkeys.show', $passkey))
        ->assertOk()
        ->assertSee((string) $passkey->getKey());

    $this->get('/people/'.$deviceSession->user->getKey().'/devices/'.$deviceSession->getKey())
        ->assertNotFound();
});

test('the sign-out broadcast goes to a channel named by the user\'s ULID', function () {
    $user = User::factory()
        ->create();

    $device = DeviceSession::factory()
        ->for($user)
        ->create();

    $event = new SignOutBroadcast($user->identifier(), [$device->identifier()]);

    expect($event->broadcastOn()[0]->name)
        ->toBe('private-'.AuthConfig::string('broadcasting.channel').'.'.$user->ulid)
        ->and($event->broadcastWith())
        ->toBe(['devices' => [$device->ulid]]);
});

test('a signed email link carries the user\'s ULID, and verifies them', function () {
    $user = User::factory()
        ->unverified()
        ->create();

    Route::get('/email/verify/{user}/{hash}', VerifyEmailController::class)
        ->middleware('auth')
        ->name('verification.verify');

    App::make('router')
        ->getRoutes()
        ->refreshNameLookups();

    $url = App::make(AuthEmailService::class)->verificationUrl($user);

    expect($url)->toStartWith('https://example.test/email/verify/'.$user->ulid.'/');

    $this->actingAs($user)
        ->get($url)
        ->assertRedirect();

    expect($user->fresh()?->hasVerifiedEmail())->toBeTrue();
});

test('an identifier is found whatever its case', function (string $identifier, string $column, Closure $recase, string $kind) {
    useIdentifier($identifier);

    $model = createModel($kind);
    $class = $model::class;

    expect($class::findByIdentifier($recase($model->getAttribute($column)))?->is($model))
        ->toBeTrue();
})
    ->with([
        'ulid' => ['ulid', 'ulid', Str::lower(...)],
        'uuid' => ['uuid', 'uuid', Str::upper(...)],
    ])
    ->with('models');

test('an identifier a model is given is stored in its usual case', function () {
    $ulid = (string) Str::ulid();

    $user = User::factory()
        ->create(['ulid' => Str::lower($ulid)]);

    expect($user->ulid)->toBe($ulid);
});

test('a table without the identifier\'s column is named before anything is saved', function () {
    useIdentifier('ulid');

    $user = new User;
    $user->setTable('password_reset_tokens');

    App::make(UlidIdentifier::class)->assign($user);
})
    ->throws(LogicException::class, 'The password_reset_tokens table has no ulid column for '.UlidIdentifier::class.'.');
