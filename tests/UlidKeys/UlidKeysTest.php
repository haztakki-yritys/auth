<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Models\ReclaimableEmail;
use Haztakki\Auth\Services\DeviceTokenService;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\ReclaimableEmailService;
use Haztakki\Auth\Services\SecurityLogService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\Ulid\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

function createUlidUser(): User
{
    return User::query()->create([
        'name' => 'Aino',
        'email' => fake()->unique()->safeEmail(),
        'password' => 'password',
    ]);
}

it('keeps the factory and hidden columns of a model that an application makes its own version of', function (string $model): void {
    $record = AuthConfig::{$model}()::factory()->create(['user_id' => createUlidUser()->getKey()]);

    expect($record)->toBeInstanceOf(AuthConfig::{$model}())
        ->and(Str::isUlid($record->getKey()))->toBeTrue()
        ->and($record->toArray())->not->toHaveKey('user_id');
})
    ->with(['deviceSessionModel', 'oneTimeCodeModel', 'passkeyModel']);

it('finds a user by a ULID key in either case', function (): void {
    $user = createUlidUser();

    expect(Str::isUlid($user->identifier()))->toBeTrue()
        ->and($user->identifier())->toBe($user->getKey())
        ->and(User::findByIdentifier(Str::upper($user->getKey()))?->is($user))->toBeTrue()
        ->and(User::findByIdentifier(Str::lower($user->getKey()))?->is($user))->toBeTrue();
});

it('finds a user whose ULID key was stored in upper case', function (): void {
    $user = User::query()->create([
        'id' => (string) Str::ulid(),
        'name' => 'Aino',
        'email' => 'aino@example.com',
        'password' => 'password',
    ]);

    expect(User::findByIdentifier(Str::lower($user->getKey()))?->is($user))->toBeTrue();
});

it('finds nobody by a value that is not a ULID', function (mixed $value): void {
    createUlidUser();

    expect(User::query()->whereIdentifier($value)->exists())->toBeFalse();
})
    ->with([42, '42', 'nonsense', null]);

it('holds, finds, and releases an old email address', function (): void {
    $this->freezeSecond();

    $user = createUlidUser();
    $other = createUlidUser();
    $service = App::make(ReclaimableEmailService::class);

    $service->hold($user, 'first@example.com');
    $service->hold($user, 'second@example.com');
    $service->hold($other, 'first@example.com');

    $held = $service->heldFor($user, 'first@example.com');

    expect(Str::isUlid($held['id'] ?? ''))->toBeTrue()
        ->and($held['since'] ?? null)->toEqual(Date::now()->startOfSecond());

    $service->releaseFrom($user, $held['id']);

    expect($service->heldFor($user, 'first@example.com'))->toBeNull()
        ->and($service->heldFor($user, 'second@example.com'))->toBeNull()
        ->and($service->heldFor($other, 'first@example.com'))->not->toBeNull();
});

it('gives every other row a ULID', function (): void {
    $user = createUlidUser();

    $code = AuthConfig::oneTimeCodeModel()::query()->create([
        'user_id' => $user->getKey(),
        'purpose' => OneTimeCodePurpose::cases()[0],
        'code_hash' => 'hash',
        'expires_at' => Date::now()->addMinute(),
    ]);

    expect(Str::isUlid($code->getKey()))->toBeTrue()
        ->and($code->user?->is($user))->toBeTrue();
});

it('uses its own model when the configuration names none', function (): void {
    Config::set('haztakki-auth.models.reclaimable_email', null);

    expect(AuthConfig::reclaimableEmailModel())->toBe(ReclaimableEmail::class);
});

it('makes every foreign key the same type as the key it points to', function (string $table): void {
    $type = fn (string $table, string $column): string => collect(Schema::getColumns($table))
        ->firstWhere('name', $column)['type'];

    expect($type($table, 'user_id'))->toBe($type('users', 'id'));
})
    ->with(['device_sessions', 'one_time_codes', 'passkeys', 'reclaimable_emails', 'recognised_devices', 'security_events', 'social_accounts']);

it('finds a device from a route by its ULID key', function (): void {
    $device = AuthConfig::deviceSessionModel()::query()->create([
        'user_id' => createUlidUser()->getKey(),
        'session_id' => 'session',
        'last_activity' => Date::now()->getTimestamp(),
    ]);

    expect($device->resolveRouteBinding(Str::upper($device->getKey()))?->is($device))
        ->toBeTrue()
        ->and($device->resolveRouteBinding('nonsense'))
        ->toBeNull();
});

it('names the actor and the administrator by their ULID keys', function (): void {
    $user = createUlidUser();
    $administrator = createUlidUser();
    $key = new DpopKey;
    $service = App::make(SecurityLogService::class);

    $service->actingAs($administrator, fn () => $service->record($user, 'changed'));

    $device = App::make(DeviceTokenService::class)->issueForImpersonation(
        $user,
        App::make(DeviceTokenService::class)->issue($administrator, Request::create('https://example.test'), new Client('Administration', dpopJkt: $key->thumbprint()))->device,
        Request::create('https://example.test'),
        new Client('Another application', dpopJkt: $key->thumbprint()),
        null,
        Date::now()->addHour(),
    )->device->refresh();

    expect($user->securityEvents()->where('type', 'changed')->sole()->actor?->is($administrator))->toBeTrue()
        ->and($device->impersonator?->is($administrator))->toBeTrue()
        ->and(App::make(ImpersonationService::class)->canContinue($device))->toBeFalse();

    Config::set('haztakki-auth.features.impersonation', true);

    expect(App::make(ImpersonationService::class)->canContinue($device))->toBeTrue();
});
