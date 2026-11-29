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
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

test('a password signs in without a device record or a country lookup', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    $result = App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    expect($result)->toBe(SignInResult::SignedIn)
        ->and(Auth::id())->toBe($user->getKey());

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
        'remote sign-out' => fn (User $user) => App::make(AccountSecurityService::class)->signOutDevice($user, 'abc', 'session'),
    ])
    ->throws(FeatureDisabledException::class);

test('passkey routes are not registered', function () {
    expect(Route::has('passkey.login'))->toBeFalse();
});

test('every migration is still published', function () {
    expect(ServiceProvider::pathsToPublish(AuthServiceProvider::class, 'haztakki-auth-migrations'))->toHaveKey(dirname(__DIR__, 2) . '/database/migrations');
});

test('the device middleware lets requests through when device sessions are off', function () {
    Route::middleware(['web', TrackDeviceSession::class])
        ->get('/tracked', fn (): string => 'ok');

    $this->actingAs(User::factory()->create())
        ->get('/tracked')
        ->assertOk();
});
