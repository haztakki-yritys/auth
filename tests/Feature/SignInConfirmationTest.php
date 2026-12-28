<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Events\IdentityConfirmed;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Services\ClientSignInService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\PasskeyService;
use Haztakki\Auth\Services\RegistrationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Testing\FakePasskey;
use Haztakki\Auth\Testing\FakeSocialProvider;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;

beforeEach(function (): void {
    Notification::fake();

    $this->key = new DpopKey;

    Config::set([
        'haztakki-auth.sign_in.counts_as_confirmation' => true,
        'passkeys.relying_party_id' => 'example.test',
        'passkeys.allowed_origins' => ['https://example.test'],
    ]);
});

function confirmingSignIn(?string $trustKey = null): ClientSignInService
{
    return App::make(SignInService::class)->forClient(test()->fakeClient(key: test()->key, trustKey: $trustKey));
}

function confirmWithCode(User $user, string $code, bool $trust = false): ?string
{
    $started = confirmingSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    return confirmingSignIn()->completeTwoFactorChallenge((string) $started->challenge, $code, signInRequest(), $trust)->trustKey;
}

function confirmWithPasskey(User $user): void
{
    $passkeyService = App::make(PasskeyService::class);

    $passkey = new FakePasskey;

    $registration = $passkeyService->registrationOptions($user);

    $passkeyService->register($user, $registration->challenge, 'Pixel 9', $passkey->register($registration));

    $options = confirmingSignIn()->passkeyOptions();

    confirmingSignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest());
}

it('counts a second factor at sign-in as confirming', function (Closure $signIn, ConfirmationMethod $method): void {
    Event::fake([IdentityConfirmed::class]);

    $user = User::factory()->withTwoFactor()->create();

    $signIn($user);

    $device = DeviceSession::query()->sole();

    expect($device)
        ->confirmed_method->toBe($method)
        ->confirmed_at->not->toBeNull();

    Event::assertNotDispatched(IdentityConfirmed::class);

    CurrentDevice::useToken($device);

    expect(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($user))->toBeTrue();

    $this->travel(Config::integer('auth.password_timeout') + 1)->seconds();

    expect(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($user))->toBeFalse();
})
    ->with([
        'a two-factor code' => [fn (User $user): mixed => confirmWithCode($user, currentOtp()), ConfirmationMethod::TwoFactor],
        'a recovery code' => [fn (User $user): mixed => confirmWithCode($user, 'recovery-code-1'), ConfirmationMethod::TwoFactor],
        'a passkey' => [fn (User $user): mixed => confirmWithPasskey($user), ConfirmationMethod::Passkey],
    ]);

it('counts nothing with the setting off', function (Closure $signIn): void {
    Config::set('haztakki-auth.sign_in.counts_as_confirmation', false);

    $signIn(User::factory()->withTwoFactor()->create());

    expect(DeviceSession::query()->sole())
        ->confirmed_method->toBeNull()
        ->confirmed_at->toBeNull();
})
    ->with([
        'a two-factor code' => fn (User $user): mixed => confirmWithCode($user, currentOtp()),
        'a passkey' => fn (User $user): mixed => confirmWithPasskey($user),
    ]);

it('counts no sign-in that proved no second factor', function (Closure $signIn): void {
    $signIn();

    expect(DeviceSession::query()->latest('id')->first())
        ->not->toBeNull()
        ->confirmed_method->toBeNull()
        ->confirmed_at->toBeNull();
})
    ->with([
        'a password' => fn (): mixed => confirmingSignIn()->attemptPassword(User::factory()->create()->email, 'password', null, signInRequest()),
        'an emailed code' => function (): void {
            Config::set('haztakki-auth.features.email_sign_in', true);

            $user = User::factory()->create();

            confirmingSignIn()->sendEmailCode($user->email);

            confirmingSignIn()->attemptEmailCode($user->email, test()->emailedCode($user), null, signInRequest());
        },
        'a texted code' => function (): void {
            $sms = test()->fakeSms();

            $user = User::factory()->withPhone()->create();

            confirmingSignIn()->sendPhoneCode((string) $user->phone);

            confirmingSignIn()->attemptPhoneCode((string) $user->phone, $sms->lastCode(), null, signInRequest());
        },
        'a new device code' => function (): void {
            Config::set('haztakki-auth.features.new_device_verification', true);

            $user = User::factory()->create();

            $started = confirmingSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

            confirmingSignIn()->completeDeviceVerification((string) $started->challenge, test()->emailedCode($user, OneTimeCodePurpose::NewDevice), signInRequest());
        },
        'a provider' => function (): void {
            Config::set('haztakki-auth.features.social_sign_in', true);

            FakeSocialProvider::register('acme', 'Acme')->signsInAs('acme-1', 'ada@example.com');

            confirmingSignIn()->attemptSocial('acme', 'token', null, null, signInRequest());
        },
        'a trusted device' => function (): void {
            Config::set('haztakki-auth.features.trusted_devices', true);

            $user = User::factory()->withTwoFactor()->create();

            $trustKey = confirmWithCode($user, currentOtp(), trust: true);

            confirmingSignIn($trustKey)->attemptPassword($user->email, 'password', null, signInRequest());
        },
        'registering' => fn (): mixed => App::make(RegistrationService::class)->registerForClient([
            'name' => 'Ada Lovelace',
            'email' => 'ada@example.com',
            'password' => 'password',
        ], test()->fakeClient(), null, signInRequest()),
    ]);
