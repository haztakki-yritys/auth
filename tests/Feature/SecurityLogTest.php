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

beforeEach(function (): void {
    Notification::fake();
});

it('fires an event and logs it when the password changes', function (): void {
    Event::fake([PasswordChanged::class]);

    $user = User::factory()
        ->create();

    $user->changePassword('a-new-password-123');

    Event::assertDispatched(PasswordChanged::class, fn (PasswordChanged $event): bool => $event->user->is($user));
});

it('gives every security event a base class to listen for', function (): void {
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

it('logs sign-ins, failed attempts, and changes', function (): void {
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

it('records where an entry came from and any details', function (): void {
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

it('logs nothing with the feature off', function (): void {
    Config::set('haztakki-auth.features.security_log', false);

    $user = User::factory()
        ->create();

    App::make(SecurityLogService::class)->record($user, 'anything');

    expect(SecurityEvent::query()->count())->toBe(0);
});

it('prunes old entries', function (): void {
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

it('carries no secrets in the two-factor event', function (): void {
    $user = User::factory()
        ->create();

    expect((new TwoFactorEnabled($user))->details())->toBe([]);
});

it('doesn\'t log signing out of another guard, even once the application switches to it', function (): void {
    Config::set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);

    $user = User::factory()
        ->create();

    Auth::shouldUse('admin');

    Event::dispatch(new Logout('admin', $user));

    $this->assertSecurityNotLogged($user, 'signed_out');

    Event::dispatch(new Logout('web', $user));

    $this->assertSecurityLogged($user, 'signed_out');
});

it('doesn\'t log signing in with another guard', function (): void {
    Config::set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);

    $user = User::factory()
        ->create();

    Auth::guard('admin')->login($user);

    $this->assertSecurityNotLogged($user, 'signed_in');
});

it('doesn\'t log a failed sign-in with another guard', function (): void {
    Config::set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);

    $user = User::factory()
        ->create();

    Auth::guard('admin')->attempt(['email' => $user->email, 'password' => 'wrong']);

    $this->assertSecurityNotLogged($user, 'sign_in_failed');
});

it('names whoever changed an account for its owner, until they are done', function (): void {
    $administrator = User::factory()->create();

    $user = User::factory()->create();

    $service = App::make(SecurityLogService::class);

    $result = $service->actingAs($administrator, function () use ($service, $user, $administrator): string {
        $user->changePassword('a-new-password-123');

        $service->record($administrator, 'something_of_their_own');

        return 'done';
    });

    $service->record($user, 'something_later');

    $entries = $user->securityEvents()->get()->keyBy('type');

    expect($result)
        ->toBe('done')
        ->and($entries['password_changed']->actor?->is($administrator))
        ->toBeTrue()
        ->and($entries['password_changed']->wasMadeBySomeoneElse())
        ->toBeTrue()
        ->and($entries['password_changed']->wasImpersonated())
        ->toBeFalse()
        ->and($entries['something_later']->wasMadeBySomeoneElse())
        ->toBeFalse()
        ->and($administrator->securityEvents()->sole()->actor_id)
        ->toBeNull();
});

it('forgets who was acting when their change fails', function (): void {
    $user = User::factory()->create();

    $service = App::make(SecurityLogService::class);

    try {
        $service->actingAs(User::factory()->create(), fn () => throw new RuntimeException);
    } catch (RuntimeException) {
    }

    $service->record($user, 'something_later');

    expect($user->securityEvents()->sole()->actor_id)->toBeNull();
});

it('keeps an entry whose actor has been deleted', function (): void {
    $administrator = User::factory()->create();

    $user = User::factory()->create();

    $service = App::make(SecurityLogService::class);

    $service->actingAs($administrator, fn () => $service->record($user, 'changed'));

    $administrator->delete();

    expect($user->securityEvents()->sole()->actor_id)->toBeNull();
});
