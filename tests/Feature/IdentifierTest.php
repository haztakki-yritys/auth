<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfiguration;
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
        'passkey' => Passkey::factory()->create(),
    };
}

it('uses ULIDs as the default identifier', function (): void {
    expect((require dirname(__DIR__, 2).'/config/haztakki-auth.php')['identifier'])
        ->toBe(UlidIdentifier::class);
});

it('fills a column identifier\'s own column as the model is created', function (string $identifier, string $column, Closure $isValid, string $kind): void {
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

it('stores nothing for the key and sqid identifiers', function (string $identifier, string $kind): void {
    Config::set('haztakki-auth.identifier', $identifier);

    $model = createModel($kind);

    expect($model->getAttribute('ulid'))
        ->toBeNull()
        ->and($model->getAttribute('uuid'))
        ->toBeNull();
})
    ->with([KeyIdentifier::class, SqidIdentifier::class])
    ->with('models');

it('keeps the column identifier value a model is given', function (): void {
    $ulid = (string) Str::ulid();

    $user = User::factory()
        ->create(['ulid' => $ulid]);

    expect($user->identifier())->toBe($ulid);
});

it('finds a model by its ULID, and by nothing else', function (string $kind): void {
    $model = createModel($kind);

    $class = $model::class;

    $found = $class::query()
        ->whereIdentifier($model->identifier())
        ->sole();

    expect($model->identifier())
        ->toBe($model->getAttribute('ulid'))
        ->and($class::findByIdentifier($model->identifier())?->is($model))
        ->toBeTrue()
        ->and($found->is($model))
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

it('finds a model by a custom column identifier, and by nothing else', function (string $kind): void {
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

it('binds models in routes by their ULID', function (): void {
    Route::middleware(SubstituteBindings::class)
        ->get('/people/{user}/devices/{deviceSession}', fn (User $user, DeviceSession $deviceSession): string => (string) $deviceSession->getKey())
        ->scopeBindings()
        ->name('people.devices.show');

    Route::middleware(SubstituteBindings::class)
        ->get('/passkeys/{passkey}', fn (Passkey $passkey): string => (string) $passkey->getKey())
        ->name('passkeys.show');

    $deviceSession = DeviceSession::factory()
        ->create();

    $passkey = Passkey::factory()
        ->create();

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

it('sends the sign-out broadcast to a channel named by the user\'s ULID', function (): void {
    $user = User::factory()
        ->create();

    $device = DeviceSession::factory()
        ->for($user)
        ->create();

    $event = new SignOutBroadcast($user->identifier(), [$device->identifier()]);

    expect($event->broadcastOn()[0]->name)
        ->toBe('private-'.AuthConfiguration::string('broadcasting.channel').'.'.$user->ulid)
        ->and($event->broadcastWith())
        ->toBe(['devices' => [$device->ulid]]);
});

it('puts the user\'s ULID in a signed email link, and verifies them', function (): void {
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

it('finds an identifier whatever its case', function (string $identifier, string $column, Closure $recase, string $kind): void {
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

it('stores an identifier a model is given in its usual case', function (): void {
    $ulid = (string) Str::ulid();

    $user = User::factory()
        ->create(['ulid' => Str::lower($ulid)]);

    expect($user->ulid)->toBe($ulid);
});

it('names the table that lacks the identifier\'s column before anything is saved', function (): void {
    useIdentifier('ulid');

    $user = User::factory()->make();

    $user->setTable('password_reset_tokens');

    App::make(UlidIdentifier::class)->assign($user);
})
    ->throws(LogicException::class, 'The password_reset_tokens table has no ulid column for '.UlidIdentifier::class.'.');
