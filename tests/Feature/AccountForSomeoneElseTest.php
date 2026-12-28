<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\ReclaimResult;
use Haztakki\Auth\Events\EmailChanged as EmailChangedEvent;
use Haztakki\Auth\Events\StolenAccountReturned;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Notifications\ConfirmEmailChange;
use Haztakki\Auth\Notifications\EmailChanged;
use Haztakki\Auth\Notifications\QueuedResetPassword;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\ReclaimableEmailService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;

beforeEach(function (): void {
    Notification::fake();

    $this->user = User::factory()->create(['email' => 'old@example.com']);

    $this->profileService = App::make(ProfileService::class);
});

it('starts a change of address for someone else without confirming it\'s them', function (): void {
    $user = $this->profileService->startEmailChange($this->user, 'NEW@example.com');

    expect($user)
        ->toBe($this->user)
        ->email->toBe('old@example.com')
        ->pending_email->toBe('new@example.com');

    Notification::assertSentTo(new AnonymousNotifiable, ConfirmEmailChange::class);

    expect($this->profileService->confirmEmailChange($user, 'new@example.com'))
        ->toBeTrue()
        ->and($this->profileService->reclaimAccount($user, 'old@example.com'))
        ->toBe(ReclaimResult::Reclaimed);
});

it('can keep every earlier address from taking the account back, without telling the old one', function (): void {
    App::make(ReclaimableEmailService::class)->hold($this->user, 'earlier@example.com');

    $this->profileService->startEmailChange($this->user, 'new@example.com', allowReclaim: false);

    // Sending the link again keeps the choice.
    $this->profileService->resendEmailChangeConfirmation($this->user->fresh());

    expect($this->profileService->confirmEmailChange($this->user->fresh(), 'new@example.com'))->toBeTrue();

    Notification::assertNotSentTo(new AnonymousNotifiable, EmailChanged::class);

    Notification::assertSentTo($this->user, EmailChanged::class);

    expect($this->profileService->reclaimAccount($this->user->fresh(), 'old@example.com'))
        ->toBe(ReclaimResult::Failed)
        ->and($this->profileService->reclaimAccount($this->user->fresh(), 'earlier@example.com'))
        ->toBe(ReclaimResult::Failed)
        ->and($this->user->fresh()?->email)
        ->toBe('new@example.com');
});

it('lets the old address take the account back again when the person changes it themselves', function (): void {
    $this->profileService->startEmailChange($this->user, 'new@example.com', allowReclaim: false);

    $this->confirmIdentity($this->user, ConfirmationMethod::Password);

    $this->profileService->update($this->user, ['name' => 'Aino', 'email' => 'other@example.com']);

    expect($this->user->fresh()?->pending_email_reclaimable)->toBeTrue();
});

it('changes nothing when the address is already the account\'s', function (): void {
    expect($this->profileService->startEmailChange($this->user, 'old@example.com')->pending_email)->toBeNull();

    Notification::assertNothingSent();
});

it('says when an address is taken, for either kind of change', function (string $method): void {
    User::factory()->create(['email' => 'taken@example.com']);

    expect(fn (): mixed => $this->profileService->{$method}($this->user, 'taken@example.com'))
        ->toThrow(ValidationException::class, 'That email address already has an account.')
        ->and($this->user->fresh())
        ->email->toBe('old@example.com')
        ->pending_email->toBeNull();
})
    ->with(['startEmailChange', 'returnStolenAccount']);

it('gives a stolen account back to its owner', function (): void {
    Event::fake([EmailChangedEvent::class, StolenAccountReturned::class]);

    updateColumns($this->user, ['email' => 'thief@example.com', 'pending_email' => 'thief-2@example.com', 'phone' => '+358401234567']);

    Passkey::factory()->for($this->user)->create();

    $this->actingAsWithDevice($this->user);

    App::make(ReclaimableEmailService::class)->hold($this->user, 'thief-3@example.com');

    $thiefToken = Password::createToken($this->user);

    $this->profileService->returnStolenAccount($this->user, 'owner@example.com');

    $user = $this->user->fresh();

    expect($user)
        ->email->toBe('owner@example.com')
        ->email_verified_at->toBeNull()
        ->pending_email->toBeNull()
        ->phone->toBeNull()
        ->and(Hash::check('password', (string) $user->password))
        ->toBeFalse()
        ->and($user->passkeys()->exists())
        ->toBeFalse()
        ->and($user->deviceSessions()->exists())
        ->toBeFalse()
        ->and($this->profileService->reclaimAccount($user, 'thief-3@example.com'))
        ->toBe(ReclaimResult::Failed)
        ->and($this->profileService->reclaimAccount($user, 'thief@example.com'))
        ->toBe(ReclaimResult::Failed)
        ->and(Password::tokenExists($user, $thiefToken))
        ->toBeFalse();

    Event::assertDispatched(EmailChangedEvent::class, fn (EmailChangedEvent $event): bool => $event->oldEmail === 'thief@example.com');

    Event::assertDispatched(StolenAccountReturned::class, fn (StolenAccountReturned $event): bool => $event->removed === ['phone', 'passkeys']);

    Auth::logout();

    $token = null;

    Notification::assertSentTo($user, QueuedResetPassword::class, function (QueuedResetPassword $notification) use (&$token): bool {
        $token = $notification->token;

        return true;
    });

    App::make(PasswordService::class)->reset([
        'email' => 'owner@example.com',
        'password' => 'new-password-123',
        'password_confirmation' => 'new-password-123',
        'token' => (string) $token,
    ], false, Request::instance());

    expect($user->fresh()?->hasVerifiedEmail())
        ->toBeTrue()
        ->and(Auth::id())
        ->toBe($user->getKey());
});

it('logs that a stolen account was returned', function (): void {
    $this->profileService->returnStolenAccount($this->user, 'owner@example.com');

    $this->assertSecurityLogged($this->user, 'stolen_account_returned');
});

it('secures an account whose owner still has its address', function (): void {
    Event::fake([EmailChangedEvent::class]);

    $this->profileService->returnStolenAccount($this->user, 'old@example.com');

    Event::assertNotDispatched(EmailChangedEvent::class);

    Notification::assertSentTo($this->user, QueuedResetPassword::class);
});
