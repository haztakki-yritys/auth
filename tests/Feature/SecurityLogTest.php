<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Events\PasswordChanged;
use Haztakki\Auth\Events\SecurityActivity;
use Haztakki\Auth\Events\TwoFactorEnabled;
use Haztakki\Auth\Models\SecurityEvent;
use Haztakki\Auth\Services\SecurityLogService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Auth\Events\Logout;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function () {
    Notification::fake();
});

test('changing the password fires an event and is logged', function () {
    Event::fake([PasswordChanged::class]);

    $user = User::factory()
        ->create();

    $user->changePassword('a-new-password-123');

    Event::assertDispatched(PasswordChanged::class, fn (PasswordChanged $event): bool => $event->user->is($user));
});

test('every security event shares a base class to listen for', function () {
    $heard = [];

    Event::listen(SecurityActivity::class, function (SecurityActivity $event) use (&$heard): void {
        $heard[] = $event->type();
    });

    $user = User::factory()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $user->enableTwoFactor();
    $user->confirmTwoFactor((new Google2FA)->getCurrentOtp((string) $user->twoFactorSecret()));
    $user->regenerateTwoFactorRecoveryCodes();
    $this->confirmIdentity($user);
    $user->disableTwoFactor();

    expect($heard)->toBe([
        'identity_confirmed',
        'identity_confirmed',
        'two_factor_enabled',
        'two_factor_recovery_codes_regenerated',
        'identity_confirmed',
        'two_factor_disabled',
    ]);
});

test('sign-ins, failed attempts and changes are logged', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    try {
        $signInService->attemptPassword($user->email, 'wrong', false, Request::instance());
    } catch (ValidationException) {
    }

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
    $user->changePassword('a-new-password-123');

    expect(
        $user->securityEvents()
            ->pluck('type')
            ->all(),
    )->toBe([
        'password_changed',
        'signed_in_from_new_device',
        'signed_in',
        'sign_in_failed',
    ]);

    $this->assertSecurityLogged($user, 'sign_in_failed');
});

test('an entry records where it came from and any details', function () {
    $user = User::factory()
        ->create();

    App::make(SecurityLogService::class)->record($user, 'exported_data', ['format' => 'csv']);

    $entry = $user->securityEvents()->sole();

    expect($entry->type)
        ->toBe('exported_data')
        ->and($entry->details)
        ->toBe(['format' => 'csv'])
        ->and($entry->ip_address)
        ->toBe('127.0.0.1')
        ->and($entry->wasImpersonated())
        ->toBeFalse();
});

test('nothing is logged with the feature off', function () {
    Config::set('haztakki-auth.features.security_log', false);

    $user = User::factory()
        ->create();

    App::make(SecurityLogService::class)->record($user, 'anything');

    expect(SecurityEvent::query()->count())->toBe(0);
});

test('old entries are pruned', function () {
    $user = User::factory()
        ->create();

    Date::setTestNow('2025-01-01');
    App::make(SecurityLogService::class)->record($user, 'old');

    Date::setTestNow('2026-06-01');
    App::make(SecurityLogService::class)->record($user, 'recent');

    $this->artisan('haztakki:auth:prune')->assertSuccessful();

    expect(
        $user->securityEvents()
            ->pluck('type')
            ->all(),
    )->toBe(['recent']);
});

test('the two-factor event carries no secrets', function () {
    $user = User::factory()
        ->create();

    expect((new TwoFactorEnabled($user))->details())->toBe([]);
});

test('signing out of another guard isn\'t logged, even once the app switches to it', function () {
    Config::set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);

    $user = User::factory()
        ->create();

    Auth::shouldUse('admin');
    Event::dispatch(new Logout('admin', $user));

    $this->assertSecurityNotLogged($user, 'signed_out');

    Event::dispatch(new Logout('web', $user));

    $this->assertSecurityLogged($user, 'signed_out');
});

test('signing in with another guard isn\'t logged', function () {
    Config::set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);

    $user = User::factory()
        ->create();

    Auth::guard('admin')->login($user);

    $this->assertSecurityNotLogged($user, 'signed_in');
});

test('a failed sign-in with another guard isn\'t logged', function () {
    Config::set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);

    $user = User::factory()
        ->create();

    Auth::guard('admin')->attempt(['email' => $user->email, 'password' => 'wrong']);

    $this->assertSecurityNotLogged($user, 'sign_in_failed');
});
