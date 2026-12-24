<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Notifications\TwoFactorChanged;
use Haztakki\Auth\Testing\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Session;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function (): void {
    Notification::fake();
});

it('lets a user change their own password', function (): void {
    $user = User::factory()
        ->create();

    $user->changePassword('a-new-long-password');

    expect(Hash::check('a-new-long-password', $user->fresh()?->password ?? ''))->toBeTrue();

    Notification::assertSentTo($user, PasswordChanged::class);
});

it('lets a user turn two-factor on and off', function (): void {
    $user = User::factory()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $user->enableTwoFactor();

    expect($user->hasTwoFactorEnabled())
        ->toBeFalse()
        ->and($user->twoFactorQrCodeSvg())
        ->toContain('<svg')
        ->and($user->twoFactorRecoveryCodes())
        ->toBe([]);

    $user->confirmTwoFactor((new Google2FA)->getCurrentOtp((string) $user->twoFactorSecret()));

    expect($user->hasTwoFactorEnabled())
        ->toBeTrue()
        ->and($user->verifyTwoFactorRecoveryCode($user->twoFactorRecoveryCodes()[0]))
        ->toBeTrue();

    $this->confirmIdentity($user);

    $user->disableTwoFactor();

    expect($user->hasTwoFactorEnabled())->toBeFalse();

    Notification::assertSentToTimes($user, TwoFactorChanged::class, 2);
});

it('lets a user update their profile and confirm a new phone number', function (): void {
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);

    $user = User::factory()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $user->updateProfile([
        'name' => 'Aino Virtanen',
        'email' => $user->email,
        'phone' => '+358401234567',
    ]);

    $user->verifyPhone((string) $sms->lastCode());

    expect($user->fresh())
        ->name->toBe('Aino Virtanen')
        ->phone->toBe('+358401234567');
});

it('lets a user sign out their other devices but never this one', function (): void {
    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create([
            'session_id' => Session::getId(),
        ]);

    $lost = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherSession = DeviceSession::factory()
        ->for($user)
        ->create();

    $user->signOutDevice($current->identifier());

    $user->signOutDevice($lost->identifier(), 'Lost phone');

    expect($user->activeDevices()->modelKeys())->toEqualCanonicalizing([$current->getKey(), $otherSession->getKey()]);

    $user->signOutOtherDevices();

    expect($user->activeDevices()->modelKeys())->toBe([$current->getKey()]);
});
