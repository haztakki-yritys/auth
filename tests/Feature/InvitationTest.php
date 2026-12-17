<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\InvitationMethod;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Notifications\Invitation;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Services\InvitationService;
use Haztakki\Auth\Testing\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;

beforeEach(function () {
    Notification::fake();

    Route::get('/invitation/{user}', fn (): string => 'accept')->name('invitation.accept');
});

function invitationRequest(User $user): Request
{
    $url = null;

    Notification::assertSentTo($user, Invitation::class, function (Invitation $notification) use (&$url): bool {
        $url = $notification->url;

        return true;
    });

    return Request::create((string) $url, 'POST');
}

test('an invited person gets a link to set up their account', function () {
    $admin = User::factory()
        ->create();

    $user = App::make(InvitationService::class)->invite([
        'name' => 'Ada',
        'email' => 'Ada@Example.com',
    ], $admin);

    expect($user->email)
        ->toBe('ada@example.com')
        ->and($user->hasVerifiedEmail())
        ->toBeFalse()
        ->and($user->hasUnacceptedInvitation())
        ->toBeTrue();

    Notification::assertSentTo($user, Invitation::class, fn (Invitation $notification): bool => str_contains($notification->url, '/invitation/'.$user->identifier())
        && str_contains($notification->url, 'signature='));

    $this->assertSecurityLogged($user, 'user_invited');
});

test('accepting sets the password, verifies the address and signs in', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));

    expect(Hash::check('a-new-password-123', (string) $user->fresh()?->password))
        ->toBeTrue()
        ->and($user->fresh()?->hasVerifiedEmail())
        ->toBeTrue()
        ->and(Auth::id())
        ->toBe($user->getKey())
        ->and($user->fresh()->hasUnacceptedInvitation())
        ->toBeFalse();
});

test('an invitation works only once', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));
    App::make(InvitationService::class)->accept($user->fresh(), 'another-password-456', false, invitationRequest($user));
})
    ->throws(ValidationException::class);

test('an invitation expires', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    Date::setTestNow(Date::now()->addDays(8));

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));
})
    ->throws(ValidationException::class);

test('resending starts the expiry again', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    Date::setTestNow(Date::now()->addDays(6));
    App::make(InvitationService::class)->resend($user);

    Date::setTestNow(Date::now()->addDays(6));
    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));

    expect(Auth::id())->toBe($user->getKey());
    Notification::assertSentToTimes($user, Invitation::class, 2);
});

test('a link from before an email change no longer works', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $oldLink = invitationRequest($user);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, $oldLink);

    $user->fresh()
        ?->forceFill(['email' => 'new@example.com', 'email_verified_at' => null])
        ->save();

    App::make(InvitationService::class)->accept($user->fresh(), 'stolen-password-456', false, $oldLink);
})
    ->throws(ValidationException::class);

test('resending makes the older link stop working', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $oldLink = invitationRequest($user);

    Date::setTestNow(Date::now()->addMinute());
    App::make(InvitationService::class)->resend($user);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, $oldLink);
})
    ->throws(ValidationException::class);

test('accepting sends no sign-in alert', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));

    Notification::assertNotSentTo($user, UnrecognisedSignIn::class);
});

function smsInvitationRequest(FakeSmsTransport $sms): Request
{
    preg_match('/https?:\/\/\S+/', $sms->lastMessage(), $matches);

    return Request::create($matches[0], 'POST');
}

test('an invitation can be sent by SMS, and accepting verifies the phone', function () {
    $sms = $this->fakeSms();

    $user = App::make(InvitationService::class)->invite([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'phone' => '+358401234567',
    ], via: InvitationMethod::Sms);

    $sms->assertSentTo('+358401234567');
    Notification::assertNotSentTo($user, Invitation::class);

    expect($user->phone)
        ->toBeNull()
        ->and($user->pending_phone)
        ->toBe('+358401234567');

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, smsInvitationRequest($sms));

    $user = $user->fresh();

    expect($user?->phone)
        ->toBe('+358401234567')
        ->and($user?->pending_phone)
        ->toBeNull()
        ->and($user?->phone_verified_at)
        ->not->toBeNull()
        ->and($user?->hasVerifiedEmail())
        ->toBeFalse()
        ->and(Auth::id())
        ->toBe($user?->getKey());
});

test('a phone given with an emailed invitation stays pending', function () {
    $sms = $this->fakeSms();

    $user = App::make(InvitationService::class)->invite([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'phone' => '+358401234567',
    ]);

    $sms->assertNothingSent();

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));

    expect($user->fresh()?->phone)
        ->toBeNull()
        ->and($user->fresh()?->pending_phone)
        ->toBe('+358401234567')
        ->and($user->fresh()?->hasVerifiedEmail())
        ->toBeTrue();
});

test('resending uses the same method unless told otherwise', function () {
    $sms = $this->fakeSms();

    $user = App::make(InvitationService::class)->invite([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'phone' => '+358401234567',
    ], via: InvitationMethod::Sms);

    Date::setTestNow(Date::now()->addMinute());
    App::make(InvitationService::class)->resend($user);

    expect($sms->sent)->toHaveCount(2);

    Date::setTestNow(Date::now()->addMinute());
    App::make(InvitationService::class)->resend($user, InvitationMethod::Email);

    Notification::assertSentToTimes($user, Invitation::class, 1);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));

    expect($user->fresh()?->hasVerifiedEmail())
        ->toBeTrue()
        ->and($user->fresh()?->phone)
        ->toBeNull();
});

test('an SMS link stops working once an email is sent instead', function () {
    $sms = $this->fakeSms();

    $user = App::make(InvitationService::class)->invite([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'phone' => '+358401234567',
    ], via: InvitationMethod::Sms);

    $smsLink = smsInvitationRequest($sms);

    App::make(InvitationService::class)->resend($user, InvitationMethod::Email);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, $smsLink);
})
    ->throws(ValidationException::class);

test('sending an invitation by SMS needs a phone number', function () {
    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com'], via: InvitationMethod::Sms);
})
    ->throws(ValidationException::class);

test('an invitation phone must be in international format', function () {
    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '0401234567']);
})
    ->throws(ValidationException::class);

test('an invitation phone must not belong to another account', function () {
    User::factory()->create(['phone' => '+358401234567', 'phone_verified_at' => Date::now()]);

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '+358401234567']);
})
    ->throws(ValidationException::class);

test('invitation phones need the phone feature', function () {
    Config::set('haztakki-auth.features.phone', false);

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '+358401234567']);
})
    ->throws(FeatureDisabledException::class);

test('signing in another way ends the invitation, so its link no longer works', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $link = invitationRequest($user);

    Auth::login($user);

    expect($user->fresh()?->hasUnacceptedInvitation())->toBeFalse();

    App::make(InvitationService::class)->accept($user->fresh(), 'stolen-password-456', false, $link);
})
    ->throws(ValidationException::class);

test('resetting the password ends the invitation', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    Event::dispatch(new PasswordReset($user));

    expect($user->fresh()?->hasUnacceptedInvitation())->toBeFalse();
});

test('an invitation can be revoked', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $link = invitationRequest($user);

    App::make(InvitationService::class)->revoke($user);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, $link);
})
    ->throws(ValidationException::class);

test('inviting an address that already has an account is a validation error', function () {
    User::factory()->create(['email' => 'ada@example.com']);

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'Ada@Example.com']);
})
    ->throws(ValidationException::class, 'already has an account');

test('invitations to one person are limited', function () {
    Config::set('haztakki-auth.throttle.limiters.invitations.max_attempts', 2);

    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    App::make(InvitationService::class)->resend($user);
    App::make(InvitationService::class)->resend($user);
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('an SMS invitation still works when the number was taken meanwhile, leaving it pending', function () {
    $sms = $this->fakeSms();

    $user = App::make(InvitationService::class)->invite([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'phone' => '+358401234567',
    ], via: InvitationMethod::Sms);

    User::factory()->create(['phone' => '+358401234567', 'phone_verified_at' => Date::now()]);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, smsInvitationRequest($sms));

    expect($user->fresh()?->phone)
        ->toBeNull()
        ->and($user->fresh()?->pending_phone)
        ->toBe('+358401234567')
        ->and(Auth::id())
        ->toBe($user->getKey());
});

test('a refused resend leaves the last link working', function () {
    Config::set('haztakki-auth.throttle.limiters.invitations.max_attempts', 1);

    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $link = invitationRequest($user);

    Date::setTestNow(Date::now()->addMinute());

    try {
        App::make(InvitationService::class)->resend($user);
    } catch (ValidationException) {
    }

    App::make(InvitationService::class)->accept($user->fresh(), 'a-new-password-123', false, $link);

    expect(Auth::id())->toBe($user->getKey());
});

test('an invitation knows when it expires', function () {
    $invitationService = App::make(InvitationService::class);
    $user = $invitationService->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    expect($invitationService->expiresAt($user)?->toDateString())
        ->toBe(
            Date::now()
                ->addDays(7)
                ->toDateString(),
        )
        ->and($invitationService->isExpired($user))
        ->toBeFalse();

    Date::setTestNow(Date::now()->addDays(8));

    expect($invitationService->isExpired($user))
        ->toBeTrue()
        ->and($user->hasUnacceptedInvitation())
        ->toBeTrue();
});

test('SMS invitations from one address are limited', function () {
    $this->fakeSms();
    Config::set('haztakki-auth.throttle.limiters.sms_per_ip.max_attempts', 1);

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '+358401234567'], via: InvitationMethod::Sms);
    App::make(InvitationService::class)->invite(['name' => 'Bea', 'email' => 'bea@example.com', 'phone' => '+358401234568'], via: InvitationMethod::Sms);
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('accepting with a remember choice that isn\'t configured leaves the invitation open', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    expect(fn () => App::make(InvitationService::class)->accept($user, 'a-new-password-123', 'fortnight', invitationRequest($user)))->toThrow(ValidationException::class);

    expect($user->fresh()->hasUnacceptedInvitation())->toBeTrue();
});

test('resending in the same second still makes the older link stop working', function () {
    Date::setTestNow(Date::now()->startOfSecond());

    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $oldLink = invitationRequest($user);

    Notification::fake();
    App::make(InvitationService::class)->resend($user);

    expect(fn () => App::make(InvitationService::class)->accept($user->fresh(), 'a-new-password-123', false, $oldLink))->toThrow(ValidationException::class);

    App::make(InvitationService::class)->accept($user->fresh(), 'a-new-password-123', false, invitationRequest($user));

    expect(Auth::id())->toBe($user->getKey());
});

test('an invitation can\'t be accepted once its account has two-factor on', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $link = invitationRequest($user);

    $user->forceFill([
        'two_factor_secret' => Crypt::encryptString('TESTSECRET234567'),
        'two_factor_confirmed_at' => Date::now(),
    ])->save();

    App::make(InvitationService::class)->accept($user->fresh(), 'a-new-password-123', false, $link);
})
    ->throws(ValidationException::class, 'expired or was already used');
