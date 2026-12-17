<?php

declare(strict_types=1);

use Haztakki\Auth\AuthServiceProvider;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Http\Middleware\TrackDeviceSession;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\DeviceTokenService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\RegistrationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

test('a password signs in without a device record or a country lookup', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    $result = App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    expect($result)
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::id())
        ->toBe($user->getKey());

    Notification::assertNothingSent();
});

test('signing out and changing the password need no device sessions', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    Auth::login($user);
    Auth::logout();

    App::make(AccountSecurityService::class)->passwordChanged($user, null, SignOutReason::PasswordChanged);

    Notification::assertSentTo($user, PasswordChanged::class);
});

test('a profile save leaves the phone number alone', function () {
    $user = User::factory()
        ->withPhone()
        ->create();

    App::make(ProfileService::class)->update($user, [
        'name' => 'New Name',
        'email' => $user->email,
        'phone' => null,
    ]);

    expect($user->refresh())
        ->name->toBe('New Name')
        ->phone->toBe('+358401234567')
        ->pending_phone_removal->toBeFalse();
});

test('a switched-off feature refuses to run', function (Closure $call) {
    $call(User::factory()->create());
})
    ->with([
        'two-factor' => fn (User $user) => App::make(TwoFactorService::class)->enable($user),
        'phone sign-in' => fn () => App::make(SignInService::class)->sendPhoneCode('+358401234567'),
        'phone verification' => fn (User $user) => App::make(ProfileService::class)->verifyPhone($user, '123456'),
        'device sessions' => fn (User $user) => App::make(DeviceSessionService::class)->active($user),
        'remote sign-out' => fn (User $user) => App::make(AccountSecurityService::class)->signOutDevice($user, 'abc'),
        'email verification' => fn (User $user) => App::make(ProfileService::class)->resendEmailVerification($user),
        'app sign-in' => fn () => App::make(SignInService::class)->forClient(new Client('App', dpopJkt: str_repeat('a', 43))),
        'app tokens' => fn (User $user) => App::make(DeviceTokenService::class)->issue($user, Request::instance(), new Client('App', dpopJkt: str_repeat('a', 43))),
    ])
    ->throws(FeatureDisabledException::class);

test('passkey routes are not registered', function () {
    expect(Route::has('passkey.login'))->toBeFalse();
});

test('every migration is still published', function () {
    expect(ServiceProvider::pathsToPublish(AuthServiceProvider::class, 'haztakki-auth-migrations'))->toHaveKey(dirname(__DIR__, 2).'/database/migrations');
});

test('the device middleware lets requests through when device sessions are off', function () {
    Route::middleware(['web', TrackDeviceSession::class])
        ->get('/tracked', fn (): string => 'ok');

    $this->actingAs(User::factory()->create())
        ->get('/tracked')
        ->assertOk();
});

test('registering sends no verification email, and a password reset still verifies the address', function () {
    Notification::fake();

    $user = App::make(RegistrationService::class)->register([
        'name' => 'Ada Lovelace',
        'email' => 'ada@example.com',
        'password' => 'password',
    ], false, Request::instance());

    $user->sendEmailVerificationNotification();

    Notification::assertNotSentTo($user, VerifyEmail::class);

    App::make(PasswordService::class)->reset([
        'email' => 'ada@example.com',
        'password' => 'new-password-123',
        'password_confirmation' => 'new-password-123',
        'token' => Password::createToken($user),
    ], false, Request::instance());

    expect($user->fresh()?->hasVerifiedEmail())->toBeTrue();
});

test('without app tokens, a token guard finds no user and a bearer header is ignored', function () {
    Route::get('/api/me', fn (Illuminate\Http\Request $request) => ['id' => $request->user()?->getKey()]);

    $this->getJson('/api/me', ['Authorization' => 'Bearer hzt_'.str_repeat('a', 49)])
        ->assertOk()
        ->assertJson(['id' => null]);

    expect(Auth::guard('token')->user())->toBeNull();
});
