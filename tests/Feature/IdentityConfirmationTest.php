<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Events\IdentityConfirmed;
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;
use Haztakki\Auth\Http\Responses\PasskeyConfirmationResponse;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Session;
use Illuminate\Validation\ValidationException;
use Laravel\Passkeys\Contracts\PasskeyConfirmationResponse as PasskeyConfirmationResponseContract;
use PragmaRX\Google2FA\Google2FA;

test('a password confirms who the person is', function () {
    Event::fake([IdentityConfirmed::class]);

    $user = User::factory()
        ->create();

    $identityConfirmationService = App::make(IdentityConfirmationService::class);

    expect($identityConfirmationService->isConfirmed($user))->toBeFalse();

    $identityConfirmationService->confirmPassword($user, 'password');

    expect($identityConfirmationService->isConfirmed($user))->toBeTrue();

    Event::assertDispatched(IdentityConfirmed::class, fn (IdentityConfirmed $event): bool => $event->method === ConfirmationMethod::Password);
});

test('a wrong password confirms nothing', function () {
    $user = User::factory()
        ->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'wrong');
})
    ->throws(ValidationException::class);

test('a two-factor code confirms who the person is', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    App::make(IdentityConfirmationService::class)->confirmTwoFactorCode($user, (new Google2FA)->getCurrentOtp('TESTSECRET234567'));

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))->toBeTrue();
});

test('a confirmation lasts for Laravel\'s password timeout', function () {
    $user = User::factory()
        ->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');

    Date::setTestNow(Date::now()->addHours(4));

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))->toBeFalse();
});

test('Laravel\'s password.confirm middleware accepts a confirmation', function () {
    $user = User::factory()
        ->create();

    Route::middleware(['web', 'auth', 'password.confirm'])->get('/danger', fn (): string => 'ok');

    Route::middleware(['web', 'auth'])->post('/confirm', function (Request $request): string {
        App::make(IdentityConfirmationService::class)->confirmPassword($request->user(), 'password');

        return 'confirmed';
    });

    Route::get('/confirm-password', fn (): string => 'confirm page')->name('password.confirm');

    $this->actingAs($user)
        ->get('/danger')
        ->assertRedirect();

    $this->post('/confirm')->assertSee('confirmed');
    $this->get('/danger')->assertSee('ok');
});

test('a passkey confirmation is recorded too', function () {
    Event::fake([IdentityConfirmed::class]);

    $user = User::factory()
        ->create();

    Auth::login($user);

    expect(App::make(PasskeyConfirmationResponseContract::class))->toBeInstanceOf(PasskeyConfirmationResponse::class);

    App::make(PasskeyConfirmationResponseContract::class)->toResponse(Request::create('/passkeys/confirm', 'POST'));

    Event::assertDispatched(IdentityConfirmed::class, fn (IdentityConfirmed $event): bool => $event->method === ConfirmationMethod::Passkey);
});

test('a code from two-factor that was never confirmed confirms nothing', function () {
    $user = User::factory()->create();
    Auth::login($user);

    $user->enableTwoFactor();

    App::make(IdentityConfirmationService::class)->confirmTwoFactorCode($user, $this->twoFactorCode($user));
})
    ->throws(ValidationException::class);

test('a custom confirmation can be marked', function () {
    Event::fake([IdentityConfirmed::class]);

    $user = User::factory()->create();

    App::make(IdentityConfirmationService::class)->markConfirmed($user, ConfirmationMethod::Custom);

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))->toBeTrue();
    Event::assertDispatched(IdentityConfirmed::class, fn (IdentityConfirmed $event): bool => $event->method === ConfirmationMethod::Custom);
});

test('a passkey confirmation clears the failed password attempts', function () {
    Config::set('haztakki-auth.throttle.limiters.identity_confirmations.max_attempts', 1);

    $user = User::factory()
        ->create();

    Auth::login($user);

    expect(fn () => App::make(IdentityConfirmationService::class)->confirmPassword($user, 'wrong-password'))->toThrow(ValidationException::class);

    App::make(PasskeyConfirmationResponseContract::class)->toResponse(Request::create('/passkeys/confirm', 'POST'));

    expect(fn () => App::make(IdentityConfirmationService::class)->confirmPassword($user, 'wrong-password'))->toThrow(ValidationException::class, 'The password is incorrect.');
});

test('a code is refused, not an error, with two-factor switched off', function () {
    Config::set('haztakki-auth.features.two_factor', false);

    $user = User::factory()
        ->create();

    App::make(IdentityConfirmationService::class)->confirmTwoFactorCode($user, '123456');
})
    ->throws(ValidationException::class);

test('a second-factor confirmation only counts for the person who made it', function () {
    $user = User::factory()->create();
    $other = User::factory()->create();

    $this->confirmIdentity($user);

    expect(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($user))
        ->toBeTrue()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($other))
        ->toBeFalse();
});

test('RequireSecondFactor asks someone with two-factor for a code or passkey, not just a password', function () {
    Route::middleware(['web', 'auth', RequireSecondFactor::class])->get('/two-factor/off', fn (): string => 'allowed');
    Route::get('/confirm-identity', fn (): string => '')->name('identity.confirm');
    Route::get('/confirm-password', fn (): string => '')->name('password.confirm');

    App::make('router')
        ->getRoutes()
        ->refreshNameLookups();

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $this->actingAs($user);
    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $this->get('/two-factor/off')->assertRedirect('/confirm-identity');
    $this->getJson('/two-factor/off')->assertStatus(423);

    $this->confirmIdentity($user);

    $this->get('/two-factor/off')->assertSee('allowed');
});

test('RequireSecondFactor asks someone without two-factor for their password', function () {
    Route::middleware(['web', 'auth', RequireSecondFactor::class])->get('/passkeys/new', fn (): string => 'allowed');
    Route::get('/confirm-password', fn (): string => '')->name('password.confirm');

    App::make('router')
        ->getRoutes()
        ->refreshNameLookups();

    $this->actingAs(User::factory()->create())
        ->get('/passkeys/new')
        ->assertRedirect('/confirm-password');
});

test('adding a passkey needs a second factor by default', function () {
    expect(Config::get('passkeys.management_middleware'))->toBe([RequireSecondFactor::class]);
});

test('a confirmation only counts for the person who made it', function () {
    $user = User::factory()->create();
    $other = User::factory()->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))
        ->toBeTrue()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmed($other))
        ->toBeFalse();
});

test('signing in forgets an earlier confirmation, including Laravel\'s own', function () {
    $user = User::factory()->create();
    $other = User::factory()->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');

    Auth::login($other);

    expect(Session::has('auth.password_confirmed_at'))
        ->toBeFalse()
        ->and(Session::has('haztakki-auth.confirmation'))
        ->toBeFalse();
});

test('Laravel\'s own password confirmation counts for the person signed in, and nobody else', function () {
    $user = User::factory()->create();
    $other = User::factory()->create();

    Auth::login($user);
    Session::passwordConfirmed();

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))
        ->toBeTrue()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmed($other))
        ->toBeFalse()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($user))
        ->toBeFalse();
});

test('a password timeout set as a string in the environment still works', function () {
    Config::set('auth.password_timeout', '10800');
    $user = User::factory()->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))->toBeTrue();
});

test('a fresh Laravel confirmation counts even after an older one through Auth has expired', function () {
    $user = User::factory()->create();
    Auth::login($user);

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');
    Date::setTestNow(Date::now()->addHours(4));
    Session::passwordConfirmed();

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))
        ->toBeTrue()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($user))
        ->toBeFalse();
});
