<?php

declare(strict_types=1);

use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;

beforeEach(function () {
    Notification::fake();
    Config::set('haztakki-auth.features.impersonation', true);

    $this->admin = User::factory()->create();
    $this->user = User::factory()->create();

    App::make(SignInService::class)->signInWithoutChallenge($this->admin, false, Request::instance());
});

test('an admin can act as someone and switch back', function () {
    $impersonationService = App::make(ImpersonationService::class);

    $impersonationService->start($this->admin, $this->user);

    expect(Auth::id())
        ->toBe($this->user->getKey())
        ->and($impersonationService->isImpersonating())
        ->toBeTrue()
        ->and($impersonationService->impersonator()?->is($this->admin))
        ->toBeTrue();

    expect($impersonationService->stop()?->is($this->admin))
        ->toBeTrue()
        ->and(Auth::id())
        ->toBe($this->admin->getKey())
        ->and($impersonationService->isImpersonating())
        ->toBeFalse();
});

test('impersonating is logged, and so is what the admin does meanwhile', function () {
    App::make(ImpersonationService::class)->start($this->admin, $this->user);

    $this->user->changePassword('a-new-password-123');

    App::make(ImpersonationService::class)->stop();

    $entries = $this->user->securityEvents()->get();

    expect($entries->pluck('type')->all())
        ->toBe([
            'impersonation_ended',
            'password_changed',
            'impersonation_started',
        ])
        ->and($entries->every(fn ($entry): bool => $entry->impersonator_id === $this->admin->getKey()))
        ->toBeTrue()
        ->and(
            $this->user->securityEvents()
                ->where('type', 'signed_in')
                ->exists(),
        )
        ->toBeFalse();
});

test('the person gets no device or sign-in alert', function () {
    App::make(ImpersonationService::class)->start($this->admin, $this->user);

    App::make(DeviceSessionService::class)->start($this->user, Request::instance());

    expect(
        DeviceSession::query()
            ->where('user_id', $this->user->getKey())
            ->exists(),
    )
        ->toBeFalse()
        ->and($this->user->recognisedDevices()->exists())
        ->toBeFalse();
});

test('signing out while impersonating leaves the person\'s remember token alone', function () {
    $this->user->forceFill(['remember_token' => 'their-token'])->save();

    App::make(ImpersonationService::class)->start($this->admin, $this->user);
    App::make(SignInService::class)->signOut();

    expect($this->user->fresh()?->getRememberToken())
        ->toBe('their-token')
        ->and(Auth::check())
        ->toBeFalse();
});

test('nobody can impersonate themselves', function () {
    App::make(ImpersonationService::class)->start($this->admin, $this->admin);
})
    ->throws(ImpersonationException::class);

test('impersonation is off unless switched on', function () {
    Config::set('haztakki-auth.features.impersonation', false);

    App::make(ImpersonationService::class)->start($this->admin, $this->user);
})
    ->throws(FeatureDisabledException::class);

test('the admin\'s password confirmation doesn\'t carry over', function () {
    App::make(IdentityConfirmationService::class)->confirmPassword($this->admin, 'password');

    App::make(ImpersonationService::class)->start($this->admin, $this->user);

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($this->admin))
        ->toBeFalse()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmed($this->user))
        ->toBeFalse();
});

test('changing the person\'s password doesn\'t give the admin their remember cookie', function () {
    Request::instance()->cookies->set(Auth::guard()->getRecallerName(), 'admin-recaller');

    App::make(ImpersonationService::class)->start($this->admin, $this->user);

    $this->user->changePassword('a-new-password-123');

    expect(Cookie::hasQueued(Auth::guard()->getRecallerName()))->toBeFalse();
});

test('a browser impersonating a deleted admin is signed out', function () {
    App::make(ImpersonationService::class)->start($this->admin, $this->user);

    $this->admin->delete();

    expect(App::make(ImpersonationService::class)->stop())
        ->toBeNull()
        ->and(Auth::check())
        ->toBeFalse();
});

test('switching back is refused once the admin\'s password has changed', function () {
    $impersonationService = App::make(ImpersonationService::class);

    $impersonationService->start($this->admin, $this->user);

    $this->admin->forceFill(['password' => 'a-brand-new-password'])->save();

    expect($impersonationService->stop())
        ->toBeNull()
        ->and(Auth::check())
        ->toBeFalse();

    $this->assertSecurityLogged($this->user, 'impersonation_ended');
});

test('the admin\'s device stays listed while impersonating', function () {
    Request::instance()->setLaravelSession(App::make('session.store'));

    $impersonationService = App::make(ImpersonationService::class);

    $impersonationService->start($this->admin, $this->user);

    Date::setTestNow(Date::now()->addMinutes(30));

    App::make(DeviceSessionService::class)->start($this->user, Request::instance());

    expect(
        DeviceSession::query()
            ->where('user_id', $this->admin->getKey())
            ->value('last_activity'),
    )
        ->toBe(Date::now()->getTimestamp())
        ->and(
            DeviceSession::query()
                ->where('user_id', $this->user->getKey())
                ->exists(),
        )
        ->toBeFalse();
});

test('an impersonation ended by force is logged against the admin', function () {
    $impersonationService = App::make(ImpersonationService::class);

    $impersonationService->start($this->admin, $this->user);

    $this->admin->forceFill(['password' => 'a-brand-new-password'])->save();

    $impersonationService->stop();

    expect(
        $this->user->securityEvents()
            ->where('type', 'signed_out')
            ->value('impersonator_id'),
    )->toBe($this->admin->getKey());
});

test('an admin\'s own second-factor confirmation doesn\'t carry over to the person they act as', function () {
    $this->user->forceFill([
        'two_factor_secret' => Crypt::encryptString('TESTSECRET234567'),
        'two_factor_confirmed_at' => Date::now(),
    ])->save();

    $this->confirmIdentity($this->admin);

    App::make(ImpersonationService::class)->start($this->admin, $this->user);

    expect(fn () => $this->user->fresh()?->disableTwoFactor())->toThrow(ValidationException::class);
});

test('starting to impersonate forgets the admin\'s identity confirmation', function () {
    $this->confirmIdentity($this->admin);

    App::make(ImpersonationService::class)->start($this->admin, $this->user);

    expect(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($this->admin))->toBeFalse();
});
