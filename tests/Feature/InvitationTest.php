<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\InvitationMethod;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Models\User as AuthUser;
use Haztakki\Auth\Notifications\Invitation;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Services\InvitationService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\ClientSignIn;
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

it('sends an invited person a link to set up their account', function () {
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

it('sets the password, verifies the address, and signs in on accepting', function () {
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

it('accepts an invitation only once', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));
    App::make(InvitationService::class)->accept($user->fresh(), 'another-password-456', false, invitationRequest($user));
})
    ->throws(ValidationException::class);

it('expires an invitation', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    Date::setTestNow(Date::now()->addDays(8));

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));
})
    ->throws(ValidationException::class);

it('starts the expiry again on resending', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    Date::setTestNow(Date::now()->addDays(6));
    App::make(InvitationService::class)->resend($user);

    Date::setTestNow(Date::now()->addDays(6));
    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));

    expect(Auth::id())->toBe($user->getKey());
    Notification::assertSentToTimes($user, Invitation::class, 2);
});

it('refuses a link from before an email change', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $oldLink = invitationRequest($user);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, $oldLink);

    $user->fresh()
        ?->forceFill(['email' => 'new@example.com', 'email_verified_at' => null])
        ->save();

    App::make(InvitationService::class)->accept($user->fresh(), 'stolen-password-456', false, $oldLink);
})
    ->throws(ValidationException::class);

it('makes the older link stop working on resending', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $oldLink = invitationRequest($user);

    Date::setTestNow(Date::now()->addMinute());
    App::make(InvitationService::class)->resend($user);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, $oldLink);
})
    ->throws(ValidationException::class);

it('sends no sign-in alert on accepting', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, invitationRequest($user));

    Notification::assertNotSentTo($user, UnrecognisedSignIn::class);
});

function smsInvitationRequest(FakeSmsTransport $sms): Request
{
    preg_match('/https?:\/\/\S+/', $sms->lastMessage(), $matches);

    return Request::create($matches[0], 'POST');
}

it('sends an invitation by SMS and verifies the phone on accepting', function () {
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

it('keeps a phone given with an emailed invitation pending', function () {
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

it('resends by the same method unless told otherwise', function () {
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

it('stops an SMS link working once an email is sent instead', function () {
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

it('needs a phone number to send an invitation by SMS', function () {
    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com'], via: InvitationMethod::Sms);
})
    ->throws(ValidationException::class);

it('needs an invitation phone in international format', function () {
    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '0401234567']);
})
    ->throws(ValidationException::class);

it('refuses an invitation phone that belongs to another account', function () {
    User::factory()->create(['phone' => '+358401234567', 'phone_verified_at' => Date::now()]);

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '+358401234567']);
})
    ->throws(ValidationException::class);

it('needs the phone feature for invitation phones', function () {
    Config::set('haztakki-auth.features.phone', false);

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '+358401234567']);
})
    ->throws(FeatureDisabledException::class);

it('ends the invitation when the person signs in another way, so its link no longer works', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $link = invitationRequest($user);

    Auth::login($user);

    expect($user->fresh()?->hasUnacceptedInvitation())->toBeFalse();

    App::make(InvitationService::class)->accept($user->fresh(), 'stolen-password-456', false, $link);
})
    ->throws(ValidationException::class);

it('ends the invitation when the password is reset', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    Event::dispatch(new PasswordReset($user));

    expect($user->fresh()?->hasUnacceptedInvitation())->toBeFalse();
});

it('revokes an invitation', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $link = invitationRequest($user);

    App::make(InvitationService::class)->revoke($user);

    App::make(InvitationService::class)->accept($user, 'a-new-password-123', false, $link);
})
    ->throws(ValidationException::class);

it('gives a validation error for inviting an address that already has an account', function () {
    User::factory()->create(['email' => 'ada@example.com']);

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'Ada@Example.com']);
})
    ->throws(ValidationException::class, 'already has an account');

it('limits invitations to one person', function () {
    Config::set('haztakki-auth.throttle.limiters.invitations.max_attempts', 2);

    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    App::make(InvitationService::class)->resend($user);
    App::make(InvitationService::class)->resend($user);
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('still accepts an SMS invitation when the number was taken meanwhile, leaving it pending', function () {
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

it('leaves the last link working after a refused resend', function () {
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

it('knows when an invitation expires', function () {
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

it('limits SMS invitations from one address', function () {
    $this->fakeSms();
    Config::set('haztakki-auth.throttle.limiters.sms_per_ip.max_attempts', 1);

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '+358401234567'], via: InvitationMethod::Sms);
    App::make(InvitationService::class)->invite(['name' => 'Bea', 'email' => 'bea@example.com', 'phone' => '+358401234568'], via: InvitationMethod::Sms);
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('leaves the invitation open when accepting with a remember choice that isn\'t configured', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    expect(fn () => App::make(InvitationService::class)->accept($user, 'a-new-password-123', 'fortnight', invitationRequest($user)))->toThrow(ValidationException::class);

    expect($user->fresh()->hasUnacceptedInvitation())->toBeTrue();
});

it('still makes the older link stop working when resending in the same second', function () {
    Date::setTestNow(Date::now()->startOfSecond());

    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $oldLink = invitationRequest($user);

    Notification::fake();
    App::make(InvitationService::class)->resend($user);

    expect(fn () => App::make(InvitationService::class)->accept($user->fresh(), 'a-new-password-123', false, $oldLink))->toThrow(ValidationException::class);

    App::make(InvitationService::class)->accept($user->fresh(), 'a-new-password-123', false, invitationRequest($user));

    expect(Auth::id())->toBe($user->getKey());
});

it('refuses an invitation once its account has two-factor on', function () {
    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);
    $link = invitationRequest($user);

    $user->forceFill([
        'two_factor_secret' => Crypt::encryptString('TESTSECRET234567'),
        'two_factor_confirmed_at' => Date::now(),
    ])->save();

    App::make(InvitationService::class)->accept($user->fresh(), 'a-new-password-123', false, $link);
})
    ->throws(ValidationException::class, 'expired or was already used');

it('refuses to invite, resend or accept while invitations are switched off', function (Closure $call): void {
    $user = User::factory()->create([
        'invited_at' => Date::now(),
        'invited_via' => InvitationMethod::Email,
    ]);

    Config::set('haztakki-auth.features.invitations', false);

    $call(App::make(InvitationService::class), $user);
})
    ->with([
        'invite' => fn (InvitationService $invitationService): AuthUser => $invitationService->invite(['name' => 'Ada', 'email' => 'ada@example.com']),
        'resend' => fn (InvitationService $invitationService, User $user): null => $invitationService->resend($user),
        'accept' => fn (InvitationService $invitationService, User $user): null => $invitationService->accept($user, 'new-password', null, Request::create('/')),
        'acceptForClient' => fn (InvitationService $invitationService, User $user): ClientSignIn => $invitationService->acceptForClient($user, 'new-password', new Client('Notes for Android', 'android', '1.0', 'Pixel 9'), null, Request::create('/')),
    ])
    ->throws(FeatureDisabledException::class);
