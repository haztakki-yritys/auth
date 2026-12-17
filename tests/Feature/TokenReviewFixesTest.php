<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\DeviceTokenRevoked;
use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Exceptions\InsecureRequestException;
use Haztakki\Auth\Exceptions\TokenKeyException;
use Haztakki\Auth\Http\Middleware\RequireAbility;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\RecognisedDevice;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\DeviceTokenService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\RegistrationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TrustedDeviceService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function () {
    Notification::fake();

    $this->key = new DpopKey;
});

function reviewClient(DpopKey $key, ?string $trustKey = null): Client
{
    return new Client('Notes for Android', 'android', '1.0', 'Pixel 9', null, $trustKey, $key->thumbprint());
}

function reviewRequest(): Request
{
    return Request::create('https://example.test/api/sign-in', 'POST', server: ['REMOTE_ADDR' => '10.0.0.1']);
}

function reviewResetCredentials(User $user): array
{
    return [
        'email' => $user->email,
        'password' => 'a-new-long-password',
        'password_confirmation' => 'a-new-long-password',
        'token' => Password::createToken($user),
    ];
}

test('a reset that fails while signing in has still signed out every other device', function () {
    $user = User::factory()->create();
    $other = issueToken($user, $this->key);

    $session = DeviceSession::factory()
        ->for($user)
        ->create();

    // Fails after the token is saved, before the sign-in finishes.
    Event::listen('eloquent.creating: '.RecognisedDevice::class, fn () => throw new RuntimeException('Saving the device failed'));

    expect(fn () => App::make(PasswordService::class)->resetForClient(reviewResetCredentials($user), reviewClient($this->key), null, reviewRequest()))
        ->toThrow(RuntimeException::class);

    expect($other->device->fresh())
        ->toBeNull()
        ->and($session->fresh())
        ->toBeNull()
        ->and(DeviceSession::query()->count())
        ->toBe(0);
});

test('a reset that asks for two-factor has already signed out every other device', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $other = issueToken($user, $this->key);

    $signIn = App::make(PasswordService::class)->resetForClient(reviewResetCredentials($user), reviewClient($this->key), null, reviewRequest());

    expect($signIn->result)
        ->toBe(SignInResult::TwoFactorRequired)
        ->and($other->device->fresh())
        ->toBeNull();
});

test('registering from an app without a token key creates no account', function () {
    Config::set('haztakki-auth.tokens.key', null);

    expect(fn () => App::make(RegistrationService::class)->registerForClient([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'password' => 'a-long-password',
    ], reviewClient($this->key), null, reviewRequest()))->toThrow(TokenKeyException::class);

    expect(User::query()->count())->toBe(0);
});

test('codes are not sent to an app without a DPoP key', function () {
    $user = User::factory()->create();

    expect(
        fn () => App::make(SignInService::class)
            ->forClient(new Client('App'))
            ->sendEmailCode($user->email),
    )->toThrow(DpopException::class);

    Notification::assertNothingSent();
});

test('a trust key works only with the DPoP key it was given to', function () {
    Config::set('haztakki-auth.features.trusted_devices', true);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->attemptPassword($user->email, 'password', null, reviewRequest());

    $code = (new Google2FA)->getCurrentOtp('TESTSECRET234567');

    $finished = App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->completeTwoFactorChallenge($started->challenge, $code, reviewRequest(), trustDevice: true);

    $same = App::make(SignInService::class)
        ->forClient(reviewClient($this->key, $finished->trustKey))
        ->attemptPassword($user->email, 'password', null, reviewRequest());

    $other = App::make(SignInService::class)
        ->forClient(reviewClient(new DpopKey, $finished->trustKey))
        ->attemptPassword($user->email, 'password', null, reviewRequest());

    expect($same->isSignedIn())
        ->toBeTrue()
        ->and($other->result)
        ->toBe(SignInResult::TwoFactorRequired);
});

test('a challenge keeps the abilities chosen when the sign-in started', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = App::make(SignInService::class)
        ->forClient(reviewClient($this->key), ['drive:read'])
        ->attemptPassword($user->email, 'password', null, reviewRequest());

    $finished = App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->completeTwoFactorChallenge($started->challenge, (new Google2FA)->getCurrentOtp('TESTSECRET234567'), reviewRequest());

    expect($finished->token?->device->abilities)->toBe(['drive:read']);
});

test('a bad DPoP proof is never reported as an error', function () {
    expect(App::make(ExceptionHandler::class)->shouldReport(DpopException::invalid('Bad')))->toBeFalse();
});

test('a proof checked by two token guards in one request is not taken for a replay', function () {
    Config::set('auth.guards.admin-token', ['driver' => 'haztakki-token', 'provider' => 'users']);

    Route::get('/api/both', fn () => ['ok' => true])->middleware([RequireAbility::using('sync'), 'auth:token']);

    $issued = issueToken(User::factory()->create(), $this->key, ['sync']);

    callWithToken('GET', '/api/both', $issued->token, $this->key)->assertOk();
});

test('a token guard whose provider holds another model signs no one in', function () {
    Config::set('auth.providers.others', ['driver' => 'eloquent', 'model' => OtherUser::class]);
    Config::set('auth.guards.other-token', ['driver' => 'haztakki-token', 'provider' => 'others']);

    Route::get('/api/other', fn () => ['ok' => true])->middleware('auth:other-token');

    $issued = issueToken(User::factory()->create(), $this->key);

    callWithToken('GET', '/api/other', $issued->token, $this->key)->assertUnauthorized();
});

test('a password change with device sessions off still ends every token', function () {
    $user = User::factory()->create();
    $issued = issueToken($user, $this->key);

    Config::set('haztakki-auth.features.device_sessions', false);

    App::make(AccountSecurityService::class)->passwordChanged($user, null, SignOutReason::PasswordChanged);

    expect($issued->device->fresh())->toBeNull();
});

test('revoking every token tells each app it was signed out', function () {
    Route::get('/api/me-review', fn () => ['ok' => true])->middleware('auth:token');

    $user = User::factory()->create();
    $issued = issueToken($user, $this->key);

    expect(App::make(DeviceTokenService::class)->revokeAll($user))->toBe(1);

    callWithToken('GET', '/api/me-review', $issued->token, $this->key)
        ->assertUnauthorized()
        ->assertJson(['code' => 'signed_out']);
});

test('a token revoked twice says so once', function () {
    Event::fake([DeviceTokenRevoked::class]);

    $issued = issueToken(User::factory()->create(), $this->key);
    $copy = DeviceSession::query()->findOrFail($issued->device->getKey());

    App::make(DeviceTokenService::class)->revoke($issued->device, DeviceSessionEndReason::SignedOut);
    App::make(DeviceTokenService::class)->revoke($copy, DeviceSessionEndReason::SignedOut);

    Event::assertDispatchedTimes(DeviceTokenRevoked::class, 1);
});

test('tokens never end by going unused when idle expiry is null', function () {
    Config::set('haztakki-auth.tokens.idle_expiry_in_days', null);

    $issued = issueToken(User::factory()->create(), $this->key);

    $this->travel(400)->days();

    expect(App::make(DeviceSessionService::class)->isExpired($issued->device->fresh()))->toBeFalse();
});

test('a token\'s security columns are never mass assignable', function () {
    expect((new DeviceSession)->isFillable('token_hash'))
        ->toBeFalse()
        ->and((new DeviceSession)->isFillable('dpop_jkt'))
        ->toBeFalse()
        ->and((new DeviceSession)->isFillable('abilities'))
        ->toBeFalse();
});

test('signing out a browser leaves a token sent with the same request alone', function () {
    $user = User::factory()->create();
    $issued = issueToken($user, $this->key);

    Route::middleware('web')->post('/web-sign-out', function () {
        Auth::guard('web')->check();
        App::make(SignInService::class)->signOut(App::make('request'));

        return ['ok' => true];
    });

    $this->actingAs($user, 'web');

    $this->call('POST', 'https://example.test/web-sign-out', server: [
        'HTTP_AUTHORIZATION' => 'DPoP '.$issued->token,
        'HTTP_DPOP' => $this->key->proof('POST', 'https://example.test/web-sign-out', accessToken: $issued->token),
    ]);

    expect($issued->device->fresh())->not->toBeNull();
});

class OtherUser extends Illuminate\Foundation\Auth\User
{
    protected $table = 'users';
}

test('a sign-out notice is only shown to whoever holds the token\'s key', function () {
    Route::get('/api/me-notice', fn () => ['ok' => true])->middleware('auth:token');

    $user = User::factory()->create();
    $issued = issueToken($user, $this->key);

    App::make(AccountSecurityService::class)->signOutDevice($user, $issued->device->identifier(), note: 'Lost phone');

    callWithToken('GET', '/api/me-notice', $issued->token, null)
        ->assertUnauthorized()
        ->assertJson(['code' => 'invalid_token'])
        ->assertJsonMissing(['note' => 'Lost phone']);

    callWithToken('GET', '/api/me-notice', $issued->token, new DpopKey)->assertJson(['code' => 'invalid_token']);

    callWithToken('GET', '/api/me-notice', $issued->token, $this->key)->assertJson(['code' => 'signed_out', 'note' => 'Lost phone']);
});

test('only the app with the sign-in\'s key learns whose challenge it is', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->attemptPassword($user->email, 'password', null, reviewRequest());

    expect(
        App::make(SignInService::class)
            ->forClient(reviewClient(new DpopKey))
            ->challengedUser($started->challenge),
    )
        ->toBeNull()
        ->and(
            App::make(SignInService::class)
                ->forClient(reviewClient($this->key))
                ->challengedUser($started->challenge)
                ?->is($user),
        )
        ->toBeTrue();
});

test('registering from an application can choose what its token may do', function () {
    $signIn = App::make(RegistrationService::class)->registerForClient([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'password' => 'a-long-password',
    ], reviewClient($this->key), null, reviewRequest(), ['drive:read']);

    expect($signIn->token?->device->abilities)->toBe(['drive:read']);
});

test('a token guard that refuses a token doesn\'t switch off the ability check for the guard that let it in', function () {
    Config::set('auth.providers.others', ['driver' => 'eloquent', 'model' => OtherUser::class]);
    Config::set('auth.guards.zz-token', ['driver' => 'haztakki-token', 'provider' => 'others']);

    Route::post('/api/write', fn () => ['ok' => true])->middleware(['auth:token', RequireAbility::using('drive:write')]);

    $issued = issueToken(User::factory()->create(), $this->key, ['drive:read']);

    callWithToken('POST', '/api/write', $issued->token, $this->key)
        ->assertForbidden()
        ->assertJson(['code' => 'missing_ability']);
});

test('no token is issued over plain HTTP', function () {
    expect(fn () => App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->attemptPassword(User::factory()->create()->email, 'password', null, Request::create('http://example.test/api/sign-in', 'POST')))
        ->toThrow(InsecureRequestException::class);

    expect(DeviceSession::query()->count())->toBe(0);
});

test('a trust key given without a proof stops working once proofs are required', function () {
    Config::set('haztakki-auth.features.trusted_devices', true);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $trustKey = App::make(TrustedDeviceService::class)->trustClient($user);

    Config::set('haztakki-auth.tokens.dpop', 'optional');

    expect(App::make(TrustedDeviceService::class)->isTrustedClient($user, $trustKey))->toBeTrue();

    Config::set('haztakki-auth.tokens.dpop', 'required');

    expect(App::make(TrustedDeviceService::class)->isTrustedClient($user, $trustKey, $this->key->thumbprint()))->toBeFalse();
});

test('a password changed in another request since it was checked issues no token', function () {
    $user = User::factory()->create();

    User::query()
        ->whereKey($user->getKey())
        ->update(['password' => Hash::make('changed-elsewhere-123')]);

    expect(fn () => App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->signInWithoutChallenge($user, null, reviewRequest()))
        ->toThrow(ValidationException::class);

    expect(DeviceSession::query()->count())->toBe(0);
});

test('a reset over plain HTTP changes nothing', function () {
    $user = User::factory()->create();
    $other = issueToken($user, $this->key);
    $credentials = reviewResetCredentials($user);

    expect(fn () => App::make(PasswordService::class)->resetForClient($credentials, reviewClient($this->key), null, Request::create('http://example.test/api/reset', 'POST')))
        ->toThrow(InsecureRequestException::class);

    expect(Hash::check('password', (string) $user->fresh()?->password))
        ->toBeTrue()
        ->and($other->device->fresh())
        ->not->toBeNull()
        ->and(Password::tokenExists($user, $credentials['token']))
        ->toBeTrue();
});

test('a good token from a blocked address is told to use a new nonce, not to wait', function () {
    Config::set('haztakki-auth.throttle.limiters.tokens.max_attempts', 1);

    Route::get('/api/me-blocked', fn () => ['ok' => true])->middleware('auth:token');

    callWithToken('GET', '/api/me-blocked', 'hzt_'.str_repeat('b', 49), null)->assertUnauthorized();

    $issued = issueToken(User::factory()->create(), $this->key);

    callWithToken('GET', '/api/me-blocked', $issued->token, $this->key, ['nonce' => 'stale'])
        ->assertUnauthorized()
        ->assertJson(['code' => 'use_dpop_nonce']);
});
