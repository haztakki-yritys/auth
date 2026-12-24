<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Http\Middleware\RequireAbility;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Notifications\SignInCode;
use Haztakki\Auth\Services\DeviceTokenService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\ExpectationFailedException;

it('keeps SMS messages with fakeSms and reads the code', function (): void {
    $sms = $this->fakeSms();

    $user = User::factory()
        ->withPhone('+358401234567')
        ->create();

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    $sms->assertSentTo('+358401234567');

    expect($sms->lastCode('+358401234567'))
        ->toHaveLength(6)
        ->and($user->exists)
        ->toBeTrue();
});

it('records the device for the requests that follow with actingAsWithDevice', function (): void {
    $user = User::factory()
        ->create();

    Route::middleware('web')->get(
        '/devices',
        fn (): int => $user->fresh()
            ?->activeDevices()
            ->count() ?? 0,
    );

    Route::middleware('web')->get(
        '/current',
        fn (): string => (string) $user->fresh()
            ?->currentDevice()
            ?->identifier(),
    );

    $device = $this->actingAsWithDevice($user)->recordedDevice($user);

    expect($device)->not->toBeNull();

    $this->get('/devices')->assertSee('1');

    $this->get('/current')->assertSee($device?->identifier() ?? 'missing');
});

it('asserts security emails by name or class', function (): void {
    Notification::fake();

    $user = User::factory()
        ->create();

    $user->changePassword('a-new-password-123');

    $this->assertSecurityEmailSent($user, 'password_changed');

    $this->assertSecurityEmailSent($user, PasswordChanged::class);

    $this->assertSecurityEmailNotSent($user, 'two_factor_changed');
});

it('reads the last code sent by email with emailedCode', function (): void {
    Notification::fake();

    $user = User::factory()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);

    expect($this->emailedCode($user))->toHaveLength(6);
});

it('finds the code among other numbers in the message with lastCode', function (): void {
    $sms = $this->fakeSms();

    $sms->send('+358401234567', 'Code 123456, valid for 10 minutes, from Web3 Inc');

    expect($sms->lastCode())->toBe('123456');
});

it('fails clearly in lastCode when a message has no single code', function (): void {
    $sms = $this->fakeSms();

    $sms->send('+358401234567', 'Set up your account at https://example.com/invitation/1?expires=1767225600');

    $sms->lastCode();
})
    ->throws(ExpectationFailedException::class, 'no single 6-digit code');

it('gives the current code from the authenticator app with twoFactorCode', function (): void {
    $user = User::factory()->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $user->enableTwoFactor();

    $user->confirmTwoFactor($this->twoFactorCode($user));

    expect($user->fresh()?->hasTwoFactorEnabled())->toBeTrue();

    $this->assertSecurityLogged($user, 'two_factor_enabled');

    $this->assertSecurityNotLogged($user, 'two_factor_disabled');
});

it('reads codes sent with the application\'s own notification class with emailedCode', function (): void {
    Notification::fake();

    $class = (new class(OneTimeCodePurpose::EmailSignIn, '') extends SignInCode {})::class;

    Config::set('haztakki-auth.notifications.sign_in_code', $class);

    $user = User::factory()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);

    Notification::assertSentTo($user, $class);

    expect($this->emailedCode($user))->toHaveLength(6);
});

it('fails when asserting the log with a class that isn\'t a security event', function (): void {
    $this->assertSecurityNotLogged(User::factory()->create(), PasswordChanged::class);
})
    ->throws(AssertionFailedError::class, "isn't a security event");

it('makes each request as that application with actingAsDevice, with its abilities, until its token is revoked', function (): void {
    Route::middleware('auth:token')->group(function (): void {
        Route::get('/api/me', fn (Request $request): array => ['id' => $request->user()?->getKey(), 'device' => CurrentDevice::token()?->identifier()]);

        Route::get('/api/sync', fn (): array => ['ok' => true])->middleware(RequireAbility::using('sync'));
    });

    $user = User::factory()->create();

    $device = $this->actingAsDevice($user, ['read']);

    $this->getJson('/api/me')
        ->assertOk()
        ->assertJson(['id' => $user->getKey(), 'device' => $device->identifier()]);

    $this->getJson('/api/sync')->assertForbidden();

    $this->assertTokenActive($device);

    App::make(DeviceTokenService::class)->revoke($device, DeviceSessionEndReason::SignedOutRemotely);

    $this->assertTokenRevoked($device);

    $this->getJson('/api/me')->assertUnauthorized();
});

it('gives what an application is sent with signInWithClient, and fails assertTokenRevoked while it lasts', function (): void {
    $user = User::factory()->create();

    $signIn = $this->signInWithClient($user, $this->fakeClient('Notes'));

    expect($signIn->isSignedIn())
        ->toBeTrue()
        ->and($signIn->token?->device->client_name)
        ->toBe('Notes');

    expect(fn (): mixed => $this->assertTokenRevoked($signIn->token))->toThrow(ExpectationFailedException::class);
});

it('acts as the newer device only when actingAsDevice is called a second time', function (): void {
    $user = User::factory()->create();

    Route::middleware('auth:token')->get('/api/device', fn (): array => ['device' => CurrentDevice::token()?->getKey()]);

    $first = $this->actingAsDevice($user);

    $second = $this->actingAsDevice($user);

    $this->getJson('/api/device')
        ->assertOk()
        ->assertJson(['device' => $second->getKey()]);

    expect($first->getKey())->not->toBe($second->getKey());
});

it('sends the token from actingAsDevice with a real DPoP proof, which can\'t be used twice', function (): void {
    $seen = [];

    Route::middleware('auth:token')->get('/api/me', function (Request $request) use (&$seen): array {
        $seen = [
            'HTTP_AUTHORIZATION' => (string) $request->header('Authorization'),
            'HTTP_DPOP' => (string) $request->header('DPoP'),
            'secure' => $request->isSecure(),
        ];

        return ['id' => $request->user()?->getKey()];
    });

    $user = User::factory()->create();

    $key = new DpopKey;

    $device = $this->actingAsDevice($user, key: $key);

    $this->getJson('/api/me')
        ->assertOk()
        ->assertJson(['id' => $user->getKey()]);

    expect($device->dpop_jkt)
        ->toBe($key->thumbprint())
        ->and($seen['HTTP_AUTHORIZATION'])
        ->toStartWith('DPoP hzt_')
        ->and($seen['HTTP_DPOP'])
        ->not->toBe('')
        ->and($seen['secure'])
        ->toBeTrue();

    // The same proof sent again is a replay, which the authenticator refuses.
    $this->call('GET', 'https://example.test/api/me', server: [
        'HTTP_AUTHORIZATION' => $seen['HTTP_AUTHORIZATION'],
        'HTTP_DPOP' => $seen['HTTP_DPOP'],
        'HTTP_ACCEPT' => 'application/json',
    ])
        ->assertUnauthorized();

    $first = $seen['HTTP_DPOP'];

    $this->getJson('/api/me')->assertOk();

    expect($seen['HTTP_DPOP'])->not->toBe($first);
});

it('sends actingAsDevice\'s requests over HTTPS, as an application does', function (): void {
    Route::middleware('auth:token')->post('/api/notes', fn (Request $request): array => ['secure' => $request->isSecure()]);

    $this->actingAsDevice(User::factory()->create());

    $this->postJson('http://example.test/api/notes')
        ->assertOk()
        ->assertJson(['secure' => true]);
});

it('uses a bearer token in actingAsDevice when DPoP is off, and a proof when it\'s required', function (string $mode, string $scheme): void {
    Config::set('haztakki-auth.tokens.dpop', $mode);

    Route::middleware('auth:token')->get('/api/scheme', fn (Request $request): array => ['scheme' => strtok((string) $request->header('Authorization'), ' '), 'proof' => $request->hasHeader('DPoP')]);

    $device = $this->actingAsDevice(User::factory()->create());

    $this->getJson('/api/scheme')
        ->assertOk()
        ->assertJson(['scheme' => $scheme, 'proof' => $scheme === 'DPoP']);

    expect($device->dpop_jkt === null)->toBe($scheme === 'Bearer');
})
    ->with([
        'off' => ['off', 'Bearer'],
        'optional' => ['optional', 'DPoP'],
        'required' => ['required', 'DPoP'],
    ]);

it('leaves a request that sets its own `Authorization` header alone in actingAsDevice', function (): void {
    Route::middleware('auth:token')->get('/api/me', fn (Request $request): array => ['id' => $request->user()?->getKey()]);

    $this->actingAsDevice(User::factory()->create());

    $this->withHeaders(['Authorization' => 'Bearer hzt_not-a-token'])
        ->getJson('/api/me')
        ->assertUnauthorized();
});

it('refuses a guard that doesn\'t take tokens in actingAsDevice', function (): void {
    $this->actingAsDevice(User::factory()->create(), guard: 'web');
})
    ->throws(AssertionFailedError::class, "doesn't use the [haztakki-token] driver");
