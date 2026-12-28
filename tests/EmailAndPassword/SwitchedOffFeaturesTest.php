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
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

it('signs in with a password without a device record or a country lookup', function (): void {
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

it('signs out and changes the password without device sessions', function (): void {
    Notification::fake();

    $user = User::factory()
        ->create();

    Auth::login($user);

    Auth::logout();

    App::make(AccountSecurityService::class)->passwordChanged($user, null, SignOutReason::PasswordChanged);

    Notification::assertSentTo($user, PasswordChanged::class);
});

it('leaves the phone number alone on a profile save', function (): void {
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

it('refuses to run a switched-off feature', function (Closure $call): void {
    $call(User::factory()->create());
})
    ->with([
        'two-factor' => fn (User $user): mixed => App::make(TwoFactorService::class)->enable($user),
        'phone sign-in' => fn (): mixed => App::make(SignInService::class)->sendPhoneCode('+358401234567'),
        'phone verification' => fn (User $user): mixed => App::make(ProfileService::class)->verifyPhone($user, '123456'),
        'device sessions' => fn (User $user): mixed => App::make(DeviceSessionService::class)->active($user),
        'remote sign-out' => fn (User $user): mixed => App::make(AccountSecurityService::class)->signOutDevice($user, 'abc'),
        'email verification' => fn (User $user): mixed => App::make(ProfileService::class)->resendEmailVerification($user),
        'application sign-in' => fn (): mixed => App::make(SignInService::class)->forClient(new Client('App', dpopJkt: str_repeat('a', 43))),
        'application tokens' => fn (User $user): mixed => App::make(DeviceTokenService::class)->issue($user, Request::instance(), new Client('App', dpopJkt: str_repeat('a', 43))),
    ])
    ->throws(FeatureDisabledException::class);

it('doesn\'t register passkey routes', function (): void {
    expect(Route::has('passkey.login'))->toBeFalse();
});

it('still publishes every migration', function (): void {
    expect(ServiceProvider::pathsToPublish(AuthServiceProvider::class, 'haztakki-auth-migrations'))->toHaveKeys(File::glob(dirname(__DIR__, 2).'/database/migrations/*.php'));
});

it('lets requests through the device middleware when device sessions are off', function (): void {
    Route::middleware(['web', TrackDeviceSession::class])
        ->get('/tracked', fn (): string => 'ok');

    $this->actingAs(User::factory()->create())
        ->get('/tracked')
        ->assertOk();
});

it('sends no verification email on registering, and still verifies the address on a password reset', function (): void {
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

it('finds no user on a token guard and ignores a bearer header without application tokens', function (): void {
    Route::get('/api/me', fn (Illuminate\Http\Request $request): array => ['id' => $request->user()?->getKey()]);

    $this->getJson('/api/me', ['Authorization' => 'Bearer hzt_'.str_repeat('a', 49)])
        ->assertOk()
        ->assertJson(['id' => null]);

    expect(Auth::guard('token')->user())->toBeNull();
});
