<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Events\IdentityConfirmed;
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;
use Haztakki\Auth\Http\Responses\PasskeyConfirmationResponse;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Facades\URL;
use Illuminate\Validation\ValidationException;
use Laravel\Passkeys\Contracts\PasskeyConfirmationResponse as PasskeyConfirmationResponseContract;

it('confirms who the person is with a password', function (): void {
    Event::fake([IdentityConfirmed::class]);

    $user = User::factory()
        ->create();

    $identityConfirmationService = App::make(IdentityConfirmationService::class);

    expect($identityConfirmationService->isConfirmed($user))->toBeFalse();

    $identityConfirmationService->confirmPassword($user, 'password');

    expect($identityConfirmationService->isConfirmed($user))->toBeTrue();

    Event::assertDispatched(IdentityConfirmed::class, fn (IdentityConfirmed $event): bool => $event->method === ConfirmationMethod::Password);
});

it('confirms nothing with a wrong password', function (): void {
    $user = User::factory()
        ->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'wrong');
})
    ->throws(ValidationException::class);

it('confirms who the person is with a two-factor code', function (): void {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    App::make(IdentityConfirmationService::class)->confirmTwoFactorCode($user, currentOtp());

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))->toBeTrue();
});

it('keeps a confirmation for Laravel\'s password timeout', function (): void {
    $user = User::factory()
        ->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');

    Date::setTestNow(Date::now()->addHours(4));

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))->toBeFalse();
});

it('satisfies Laravel\'s password.confirm middleware with a confirmation', function (): void {
    $user = User::factory()
        ->create();

    Route::middleware(['web', 'auth', 'password.confirm'])->get('/danger', fn (): string => 'ok');

    Route::middleware(['web', 'auth'])->post('/confirm', function (Request $request): string {
        App::make(IdentityConfirmationService::class)->confirmPassword($request->user(), 'password');

        return 'confirmed';
    });

    $this->actingAs($user)
        ->get('/danger')
        ->assertRedirect();

    $this->post('/confirm')->assertSee('confirmed');

    $this->get('/danger')->assertSee('ok');
});

it('records a passkey confirmation too', function (): void {
    Event::fake([IdentityConfirmed::class]);

    $user = User::factory()
        ->create();

    Auth::login($user);

    expect(App::make(PasskeyConfirmationResponseContract::class))->toBeInstanceOf(PasskeyConfirmationResponse::class);

    App::make(PasskeyConfirmationResponseContract::class)->toResponse(Request::create(URL::route('passkey.confirm'), 'POST'));

    Event::assertDispatched(IdentityConfirmed::class, fn (IdentityConfirmed $event): bool => $event->method === ConfirmationMethod::Passkey);
});

it('confirms nothing with a code from two-factor that was never confirmed', function (): void {
    $user = User::factory()->create();

    Auth::login($user);

    $user->enableTwoFactor();

    App::make(IdentityConfirmationService::class)->confirmTwoFactorCode($user, $this->twoFactorCode($user));
})
    ->throws(ValidationException::class);

it('marks a custom confirmation', function (): void {
    Event::fake([IdentityConfirmed::class]);

    $user = User::factory()->create();

    App::make(IdentityConfirmationService::class)->markConfirmed($user, ConfirmationMethod::Custom);

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))->toBeTrue();

    Event::assertDispatched(IdentityConfirmed::class, fn (IdentityConfirmed $event): bool => $event->method === ConfirmationMethod::Custom);
});

it('clears the failed password attempts on a passkey confirmation', function (): void {
    Config::set('haztakki-auth.throttle.limiters.identity_confirmations.max_attempts', 1);

    $user = User::factory()
        ->create();

    Auth::login($user);

    expect(function () use ($user): void {
        App::make(IdentityConfirmationService::class)->confirmPassword($user, 'wrong-password');
    })->toThrow(ValidationException::class);

    App::make(PasskeyConfirmationResponseContract::class)->toResponse(Request::create(URL::route('passkey.confirm'), 'POST'));

    expect(function () use ($user): void {
        App::make(IdentityConfirmationService::class)->confirmPassword($user, 'wrong-password');
    })->toThrow(ValidationException::class, 'The password is incorrect.');
});

it('refuses a code, rather than erroring, with two-factor switched off', function (): void {
    Config::set('haztakki-auth.features.two_factor', false);

    $user = User::factory()
        ->create();

    App::make(IdentityConfirmationService::class)->confirmTwoFactorCode($user, '123456');
})
    ->throws(ValidationException::class);

it('counts a second-factor confirmation only for the person who made it', function (): void {
    $user = User::factory()->create();

    $otherUser = User::factory()->create();

    $this->confirmIdentity($user);

    expect(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($user))
        ->toBeTrue()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($otherUser))
        ->toBeFalse();
});

it('asks someone with two-factor for a code or passkey, not just a password, through RequireSecondFactor', function (): void {
    Route::middleware(['web', 'auth', RequireSecondFactor::class])->get('/two-factor/off', fn (): string => 'allowed');

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $this->actingAs($user);

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $this->get('/two-factor/off')->assertRedirect(URL::route('identity.confirm'));

    $this->getJson('/two-factor/off')->assertStatus(423);

    $this->confirmIdentity($user);

    $this->get('/two-factor/off')->assertSee('allowed');
});

it('asks someone without two-factor for their password through RequireSecondFactor', function (): void {
    Route::middleware(['web', 'auth', RequireSecondFactor::class])->get('/passkeys/new', fn (): string => 'allowed');

    $this->actingAs(User::factory()->create())
        ->get('/passkeys/new')
        ->assertRedirect(URL::route('password.confirm'));
});

it('needs a second factor to add a passkey by default', function (): void {
    expect(Config::get('passkeys.management_middleware'))->toBe([RequireSecondFactor::class]);
});

it('counts a confirmation only for the person who made it', function (): void {
    $user = User::factory()->create();

    $otherUser = User::factory()->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))
        ->toBeTrue()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmed($otherUser))
        ->toBeFalse();
});

it('forgets an earlier confirmation on signing in, including Laravel\'s own', function (): void {
    $user = User::factory()->create();

    $otherUser = User::factory()->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');

    Auth::login($otherUser);

    expect(Session::has('auth.password_confirmed_at'))
        ->toBeFalse()
        ->and(Session::has('haztakki-auth.confirmation'))
        ->toBeFalse();
});

it('counts Laravel\'s own password confirmation for the person signed in, and nobody else', function (): void {
    $user = User::factory()->create();

    $otherUser = User::factory()->create();

    Auth::login($user);

    Session::passwordConfirmed();

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))
        ->toBeTrue()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmed($otherUser))
        ->toBeFalse()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($user))
        ->toBeFalse();
});

it('still accepts a password timeout set as a string in the environment', function (): void {
    Config::set('auth.password_timeout', '10800');

    $user = User::factory()->create();

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))->toBeTrue();
});

it('counts a fresh Laravel confirmation even after an older one through Auth has expired', function (): void {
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

it('asks for a second factor, listing every kind, before recovery codes are regenerated', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    Auth::login($user);

    App::make(TwoFactorService::class)->regenerateRecoveryCodes($user);
})
    ->throws(ValidationException::class, 'Confirm it’s you with a code from your authenticator app, a recovery code, or a passkey first.');
