<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Events\AccountDeleted;
use Haztakki\Auth\Events\EmailChanged as EmailChangedEvent;
use Haztakki\Auth\Notifications\EmailChanged;
use Haztakki\Auth\Notifications\QueuedResetPassword;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;

beforeEach(function (): void {
    Notification::fake();

    // Whichever account comes first without an address must never stand in for the one asked about.
    $this->other = User::factory()->withoutEmail()->create();

    $this->user = User::factory()->withoutEmail()->create();

    $this->profileService = App::make(ProfileService::class);
});

it('is given its first address by an administrator', function (): void {
    Event::fake([EmailChangedEvent::class]);

    $this->profileService->startEmailChange($this->user, 'new@example.com');

    expect($this->profileService->confirmEmailChange($this->user, 'new@example.com'))
        ->toBeTrue()
        ->and($this->user->fresh()?->email)
        ->toBe('new@example.com')
        ->and($this->user->fresh()?->hasVerifiedEmail())
        ->toBeTrue();

    Event::assertDispatched(EmailChangedEvent::class, fn (EmailChangedEvent $event): bool => $event->oldEmail === null && $event->newEmail === 'new@example.com');

    Notification::assertSentTo($this->user, EmailChanged::class, function (EmailChanged $notification): bool {
        $html = (string) $notification->toMail($this->user)->render();

        return str_contains($html, 'new@example.com') && ! str_contains($html, (string) __('haztakki-auth::emails.email_changed.old_address'));
    });
});

it('is given back to its owner, with a link to choose a password', function (): void {
    Event::fake([EmailChangedEvent::class]);

    $this->profileService->returnStolenAccount($this->user, 'owner@example.com');

    expect($this->user->fresh()?->email)->toBe('owner@example.com');

    Event::assertDispatched(EmailChangedEvent::class, fn (EmailChangedEvent $event): bool => $event->oldEmail === null);

    Notification::assertSentTo($this->user, QueuedResetPassword::class);
});

it('gets no reset link, and neither does another account without an address', function (): void {
    expect(App::make(PasswordService::class)->sendResetLinkTo($this->user))->toBe(Password::INVALID_USER);

    Notification::assertNothingSent();

    expect(DB::table('password_reset_tokens')->count())->toBe(0);
});

it('changes its name and phone without an address', function (): void {
    $this->fakeSms();

    $this->confirmIdentity($this->user, ConfirmationMethod::Password);

    $this->profileService->update($this->user, ['name' => 'Aino', 'email' => null]);

    updateColumns($this->user, ['phone' => '+358401234567', 'phone_verified_at' => Date::now()]);

    $this->profileService->requestPhoneRemoval($this->user);

    expect($this->user->fresh())
        ->name->toBe('Aino')
        ->email->toBeNull()
        ->pending_phone_removal->toBeTrue();
});

it('signs in on a new device, as there\'s nowhere to send a code', function (): void {
    Config::set('haztakki-auth.features.new_device_verification', true);

    expect(App::make(SignInService::class)->beginSignIn($this->user, null, signInRequest()))->toBe(SignInResult::SignedIn);

    $signIn = App::make(SignInService::class)
        ->forClient($this->fakeClient())
        ->beginSignIn($this->user, null, signInRequest());

    expect($signIn->isSignedIn())->toBeTrue();
});

it('names its two-factor code after the person', function (): void {
    $this->confirmIdentity($this->user, ConfirmationMethod::Password);

    $service = App::make(TwoFactorService::class);

    $service->enable($this->user);

    expect($service->qrCodeUrl($this->user))->toContain(rawurlencode($this->user->name));
});

it('is deleted once its grace period ends', function (): void {
    Event::fake([AccountDeleted::class]);

    $this->user->scheduleDeletion();

    Date::setTestNow(Date::now()->addDays(15));

    $this->artisan('haztakki:auth:delete-accounts')->expectsOutputToContain('Deleted 1 account.');

    Event::assertDispatched(AccountDeleted::class, fn (AccountDeleted $event): bool => $event->email === null);
});
