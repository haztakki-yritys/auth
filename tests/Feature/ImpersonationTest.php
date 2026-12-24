<?php

declare(strict_types=1);

use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\SecurityEvent;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;

beforeEach(function (): void {
    Notification::fake();

    Config::set('haztakki-auth.features.impersonation', true);

    $this->administrator = User::factory()->create();

    $this->user = User::factory()->create();

    App::make(SignInService::class)->signInWithoutChallenge($this->administrator, false, Request::instance());
});

it('lets an administrator act as someone and switch back', function (): void {
    $impersonationService = App::make(ImpersonationService::class);

    $impersonationService->start($this->administrator, $this->user);

    expect(Auth::id())
        ->toBe($this->user->getKey())
        ->and($impersonationService->isImpersonating())
        ->toBeTrue()
        ->and($impersonationService->impersonator()?->is($this->administrator))
        ->toBeTrue();

    expect($impersonationService->stop()?->is($this->administrator))
        ->toBeTrue()
        ->and(Auth::id())
        ->toBe($this->administrator->getKey())
        ->and($impersonationService->isImpersonating())
        ->toBeFalse();
});

it('logs the impersonation and what the administrator does meanwhile', function (): void {
    App::make(ImpersonationService::class)->start($this->administrator, $this->user);

    $this->user->changePassword('a-new-password-123');

    App::make(ImpersonationService::class)->stop();

    $entries = $this->user->securityEvents()->get();

    expect($entries->pluck('type')->all())
        ->toBe([
            'impersonation_ended',
            'password_changed',
            'impersonation_started',
        ])
        ->and($entries->every(fn (SecurityEvent $entry): bool => $entry->impersonator_id === $this->administrator->getKey()))
        ->toBeTrue()
        ->and(
            $this->user->securityEvents()
                ->where('type', 'signed_in')
                ->exists(),
        )
        ->toBeFalse();
});

it('gives the person no device or sign-in alert', function (): void {
    App::make(ImpersonationService::class)->start($this->administrator, $this->user);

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

it('leaves the person\'s remember token alone when signing out while impersonating', function (): void {
    $this->user->setRememberToken('their-token');

    $this->user->save();

    App::make(ImpersonationService::class)->start($this->administrator, $this->user);

    App::make(SignInService::class)->signOut();

    expect($this->user->fresh()?->getRememberToken())
        ->toBe('their-token')
        ->and(Auth::check())
        ->toBeFalse();
});

it('never lets anybody impersonate themselves', function (): void {
    App::make(ImpersonationService::class)->start($this->administrator, $this->administrator);
})
    ->throws(ImpersonationException::class);

it('keeps impersonation off unless switched on', function (): void {
    Config::set('haztakki-auth.features.impersonation', false);

    App::make(ImpersonationService::class)->start($this->administrator, $this->user);
})
    ->throws(FeatureDisabledException::class);

it('doesn\'t carry the administrator\'s password confirmation over', function (): void {
    App::make(IdentityConfirmationService::class)->confirmPassword($this->administrator, 'password');

    App::make(ImpersonationService::class)->start($this->administrator, $this->user);

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($this->administrator))
        ->toBeFalse()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmed($this->user))
        ->toBeFalse();
});

it('doesn\'t give the administrator the person\'s remember cookie when the person\'s password changes', function (): void {
    Request::instance()->cookies->set(Auth::guard()->getRecallerName(), 'administrator-recaller');

    App::make(ImpersonationService::class)->start($this->administrator, $this->user);

    $this->user->changePassword('a-new-password-123');

    expect(Cookie::hasQueued(Auth::guard()->getRecallerName()))->toBeFalse();
});

it('signs out a browser impersonating a deleted administrator', function (): void {
    App::make(ImpersonationService::class)->start($this->administrator, $this->user);

    $this->administrator->delete();

    expect(App::make(ImpersonationService::class)->stop())
        ->toBeNull()
        ->and(Auth::check())
        ->toBeFalse();
});

it('refuses switching back once the administrator\'s password has changed', function (): void {
    $impersonationService = App::make(ImpersonationService::class);

    $impersonationService->start($this->administrator, $this->user);

    $this->administrator->update(['password' => 'a-brand-new-password']);

    expect($impersonationService->stop())
        ->toBeNull()
        ->and(Auth::check())
        ->toBeFalse();

    $this->assertSecurityLogged($this->user, 'impersonation_ended');
});

it('keeps the administrator\'s device listed while impersonating', function (): void {
    Request::instance()->setLaravelSession(App::make('session.store'));

    $impersonationService = App::make(ImpersonationService::class);

    $impersonationService->start($this->administrator, $this->user);

    Date::setTestNow(Date::now()->addMinutes(30));

    App::make(DeviceSessionService::class)->start($this->user, Request::instance());

    expect(
        DeviceSession::query()
            ->where('user_id', $this->administrator->getKey())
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

it('logs an impersonation ended by force against the administrator', function (): void {
    $impersonationService = App::make(ImpersonationService::class);

    $impersonationService->start($this->administrator, $this->user);

    $this->administrator->update(['password' => 'a-brand-new-password']);

    $impersonationService->stop();

    expect(
        $this->user->securityEvents()
            ->where('type', 'signed_out')
            ->value('impersonator_id'),
    )->toBe($this->administrator->getKey());
});

it('doesn\'t carry an administrator\'s own second-factor confirmation over to the person they act as', function (): void {
    $this->user = User::factory()
        ->withTwoFactor()
        ->create();

    $this->confirmIdentity($this->administrator);

    App::make(ImpersonationService::class)->start($this->administrator, $this->user);

    expect(function (): void {
        $this->user->fresh()?->disableTwoFactor();
    })->toThrow(ValidationException::class);
});

it('forgets the administrator\'s identity confirmation on starting to impersonate', function (): void {
    $this->confirmIdentity($this->administrator);

    App::make(ImpersonationService::class)->start($this->administrator, $this->user);

    expect(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($this->administrator))->toBeFalse();
});
