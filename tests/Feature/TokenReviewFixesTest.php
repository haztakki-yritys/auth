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

beforeEach(function (): void {
    Notification::fake();

    $this->key = new DpopKey;
});

function reviewClient(DpopKey $key, ?string $trustKey = null): Client
{
    return new Client('Notes for Android', 'android', '1.0', 'Pixel 9', null, $trustKey, $key->thumbprint());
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

it('signs out every other device even when a reset fails while signing in', function (): void {
    $user = User::factory()->create();

    $otherToken = issueToken($user, $this->key);

    $session = DeviceSession::factory()
        ->for($user)
        ->create();

    // Fails after the token is saved, before the sign-in finishes.
    Event::listen('eloquent.creating: '.RecognisedDevice::class, fn (): never => throw new RuntimeException('Saving the device failed'));

    expect(fn (): mixed => App::make(PasswordService::class)->resetForClient(reviewResetCredentials($user), reviewClient($this->key), null, signInRequest()))
        ->toThrow(RuntimeException::class);

    expect($otherToken->device->fresh())
        ->toBeNull()
        ->and($session->fresh())
        ->toBeNull()
        ->and(DeviceSession::query()->count())
        ->toBe(0);
});

it('signs out every other device before a reset asks for two-factor', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $otherToken = issueToken($user, $this->key);

    $signIn = App::make(PasswordService::class)->resetForClient(reviewResetCredentials($user), reviewClient($this->key), null, signInRequest());

    expect($signIn->result)
        ->toBe(SignInResult::TwoFactorRequired)
        ->and($otherToken->device->fresh())
        ->toBeNull();
});

it('creates no account when registering from an application without a token key', function (): void {
    Config::set('haztakki-auth.tokens.key', null);

    expect(fn (): mixed => App::make(RegistrationService::class)->registerForClient([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'password' => 'a-long-password',
    ], reviewClient($this->key), null, signInRequest()))->toThrow(TokenKeyException::class);

    expect(User::query()->count())->toBe(0);
});

it('sends no codes to an application without a DPoP key', function (): void {
    $user = User::factory()->create();

    expect(
        fn (): mixed => App::make(SignInService::class)
            ->forClient(new Client('App'))
            ->sendEmailCode($user->email),
    )->toThrow(DpopException::class);

    Notification::assertNothingSent();
});

it('accepts a trust key only with the DPoP key it was given to', function (): void {
    Config::set('haztakki-auth.features.trusted_devices', true);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->attemptPassword($user->email, 'password', null, signInRequest());

    $code = currentOtp();

    $finished = App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->completeTwoFactorChallenge($started->challenge, $code, signInRequest(), trustDevice: true);

    $sameKeyAttempt = App::make(SignInService::class)
        ->forClient(reviewClient($this->key, $finished->trustKey))
        ->attemptPassword($user->email, 'password', null, signInRequest());

    $otherKeyAttempt = App::make(SignInService::class)
        ->forClient(reviewClient(new DpopKey, $finished->trustKey))
        ->attemptPassword($user->email, 'password', null, signInRequest());

    expect($sameKeyAttempt->isSignedIn())
        ->toBeTrue()
        ->and($otherKeyAttempt->result)
        ->toBe(SignInResult::TwoFactorRequired);
});

it('keeps the abilities chosen when the sign-in started through a challenge', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = App::make(SignInService::class)
        ->forClient(reviewClient($this->key), ['drive:read'])
        ->attemptPassword($user->email, 'password', null, signInRequest());

    $finished = App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->completeTwoFactorChallenge($started->challenge, currentOtp(), signInRequest());

    expect($finished->token?->device->abilities)->toBe(['drive:read']);
});

it('never reports a bad DPoP proof as an error', function (): void {
    expect(App::make(ExceptionHandler::class)->shouldReport(DpopException::invalid('Bad')))->toBeFalse();
});

it('doesn\'t take a proof checked by two token guards in one request for a replay', function (): void {
    Config::set('auth.guards.admin-token', ['driver' => 'haztakki-token', 'provider' => 'users']);

    Route::get('/api/both', fn (): array => ['ok' => true])->middleware([RequireAbility::using('sync'), 'auth:token']);

    $issued = issueToken(User::factory()->create(), $this->key, ['sync']);

    callWithToken('GET', '/api/both', $issued->token, $this->key)->assertOk();
});

it('signs no one in on a token guard whose provider holds another model', function (): void {
    Config::set('auth.providers.others', ['driver' => 'eloquent', 'model' => OtherUser::class]);

    Config::set('auth.guards.other-token', ['driver' => 'haztakki-token', 'provider' => 'others']);

    Route::get('/api/other', fn (): array => ['ok' => true])->middleware('auth:other-token');

    $issued = issueToken(User::factory()->create(), $this->key);

    callWithToken('GET', '/api/other', $issued->token, $this->key)->assertUnauthorized();
});

it('still ends every token on a password change with device sessions off', function (): void {
    $user = User::factory()->create();

    $issued = issueToken($user, $this->key);

    Config::set('haztakki-auth.features.device_sessions', false);

    App::make(AccountSecurityService::class)->passwordChanged($user, null, SignOutReason::PasswordChanged);

    expect($issued->device->fresh())->toBeNull();
});

it('tells each application it was signed out when revoking every token', function (): void {
    Route::get('/api/me-review', fn (): array => ['ok' => true])->middleware('auth:token');

    $user = User::factory()->create();

    $issued = issueToken($user, $this->key);

    expect(App::make(DeviceTokenService::class)->revokeAll($user))->toBe(1);

    callWithToken('GET', '/api/me-review', $issued->token, $this->key)
        ->assertUnauthorized()
        ->assertJson(['code' => 'signed_out']);
});

it('says so only once when a token is revoked twice', function (): void {
    Event::fake([DeviceTokenRevoked::class]);

    $issued = issueToken(User::factory()->create(), $this->key);

    $copy = DeviceSession::query()->findOrFail($issued->device->getKey());

    App::make(DeviceTokenService::class)->revoke($issued->device, DeviceSessionEndReason::SignedOut);

    App::make(DeviceTokenService::class)->revoke($copy, DeviceSessionEndReason::SignedOut);

    Event::assertDispatchedTimes(DeviceTokenRevoked::class, 1);
});

it('never ends tokens for going unused when idle expiry is null', function (): void {
    Config::set('haztakki-auth.tokens.idle_expiry_in_days', null);

    $issued = issueToken(User::factory()->create(), $this->key);

    $this->travel(400)->days();

    expect(App::make(DeviceSessionService::class)->isExpired($issued->device->fresh()))->toBeFalse();
});

it('never makes a token\'s security columns mass assignable', function (): void {
    $deviceSession = DeviceSession::factory()->make();

    expect($deviceSession->isFillable('token_hash'))
        ->toBeFalse()
        ->and($deviceSession->isFillable('dpop_jkt'))
        ->toBeFalse()
        ->and($deviceSession->isFillable('abilities'))
        ->toBeFalse();
});

it('leaves a token sent with the same request alone when signing out a browser', function (): void {
    $user = User::factory()->create();

    $issued = issueToken($user, $this->key);

    Route::middleware('web')->post('/web-sign-out', function (): array {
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

it('only shows a sign-out notice to whoever holds the token\'s key', function (): void {
    Route::get('/api/me-notice', fn (): array => ['ok' => true])->middleware('auth:token');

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

it('only tells the application with the sign-in\'s key whose challenge it is', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->attemptPassword($user->email, 'password', null, signInRequest());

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

it('lets registering from an application choose what its token may do', function (): void {
    $signIn = App::make(RegistrationService::class)->registerForClient([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'password' => 'a-long-password',
    ], reviewClient($this->key), null, signInRequest(), ['drive:read']);

    expect($signIn->token?->device->abilities)->toBe(['drive:read']);
});

it('doesn\'t switch off the ability check for the guard that let a token in when another token guard refuses it', function (): void {
    Config::set('auth.providers.others', ['driver' => 'eloquent', 'model' => OtherUser::class]);

    Config::set('auth.guards.zz-token', ['driver' => 'haztakki-token', 'provider' => 'others']);

    Route::post('/api/write', fn (): array => ['ok' => true])->middleware(['auth:token', RequireAbility::using('drive:write')]);

    $issued = issueToken(User::factory()->create(), $this->key, ['drive:read']);

    callWithToken('POST', '/api/write', $issued->token, $this->key)
        ->assertForbidden()
        ->assertJson(['code' => 'missing_ability']);
});

it('issues no token over plain HTTP', function (): void {
    expect(fn (): mixed => App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->attemptPassword(User::factory()->create()->email, 'password', null, Request::create('http://example.test/api/sign-in', 'POST')))
        ->toThrow(InsecureRequestException::class);

    expect(DeviceSession::query()->count())->toBe(0);
});

it('stops accepting a trust key given without a proof once proofs are required', function (): void {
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

it('issues no token when the password changed in another request since it was checked', function (): void {
    $user = User::factory()->create();

    User::query()
        ->whereKey($user->getKey())
        ->update(['password' => Hash::make('changed-elsewhere-123')]);

    expect(fn (): mixed => App::make(SignInService::class)
        ->forClient(reviewClient($this->key))
        ->signInWithoutChallenge($user, null, signInRequest()))
        ->toThrow(ValidationException::class);

    expect(DeviceSession::query()->count())->toBe(0);
});

it('changes nothing on a reset over plain HTTP', function (): void {
    $user = User::factory()->create();

    $otherToken = issueToken($user, $this->key);

    $credentials = reviewResetCredentials($user);

    expect(fn (): mixed => App::make(PasswordService::class)->resetForClient($credentials, reviewClient($this->key), null, Request::create('http://example.test/api/reset', 'POST')))
        ->toThrow(InsecureRequestException::class);

    expect(Hash::check('password', (string) $user->fresh()?->password))
        ->toBeTrue()
        ->and($otherToken->device->fresh())
        ->not->toBeNull()
        ->and(Password::tokenExists($user, $credentials['token']))
        ->toBeTrue();
});

it('tells a good token from a blocked address to use a new nonce, not to wait', function (): void {
    Config::set('haztakki-auth.throttle.limiters.tokens.max_attempts', 1);

    Route::get('/api/me-blocked', fn (): array => ['ok' => true])->middleware('auth:token');

    callWithToken('GET', '/api/me-blocked', 'hzt_'.str_repeat('b', 49), null)->assertUnauthorized();

    $issued = issueToken(User::factory()->create(), $this->key);

    callWithToken('GET', '/api/me-blocked', $issued->token, $this->key, ['nonce' => 'stale'])
        ->assertUnauthorized()
        ->assertJson(['code' => 'use_dpop_nonce']);
});
