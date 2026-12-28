<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\PhoneChange;
use Haztakki\Auth\Enums\ReclaimResult;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\AccountReclaimed as AccountReclaimedEvent;
use Haztakki\Auth\Http\Controllers\ConfirmEmailChangeController;
use Haztakki\Auth\Http\Controllers\ReclaimAccountController;
use Haztakki\Auth\Http\Controllers\VerifyEmailController;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Notifications\AccountReclaimed;
use Haztakki\Auth\Notifications\ConfirmEmailChange;
use Haztakki\Auth\Notifications\EmailChangeCancelled;
use Haztakki\Auth\Notifications\EmailChanged;
use Haztakki\Auth\Notifications\PhoneChangeCancelled;
use Haztakki\Auth\Notifications\PhoneChanged;
use Haztakki\Auth\Rules\NotTakenByAnotherUser;
use Haztakki\Auth\Services\AccountDeletionService;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\AuthEmailService;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\RegistrationService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Support\PhoneNumber;
use Haztakki\Auth\Testing\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Auth\Events\Registered;
use Illuminate\Auth\Events\Verified;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;
use Mockery\MockInterface;

it('creates the account, fires Registered, and signs in on registering', function (): void {
    Event::fake([
        Registered::class,
    ]);

    $user = App::make(RegistrationService::class)->register([
        'name' => 'Ada Lovelace',
        'email' => 'ada@example.com',
        'password' => 'password',
    ], false, Request::instance());

    expect($user)
        ->toBeInstanceOf(User::class)
        ->and(Auth::id())
        ->toBe($user->getKey())
        ->and($user->recognisedDevices()->count())
        ->toBe(1);

    Event::assertDispatched(Registered::class);
});

it('sends an email change to the new address for confirmation, then verifies it', function (): void {
    Notification::fake();

    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $profileService = App::make(ProfileService::class);

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $profileService->update($user, [
        'name' => $user->name,
        'email' => 'new@example.com',
        'phone' => null,
    ]);

    expect($user->fresh()?->email)->toBe('old@example.com');

    Notification::assertSentTo(new AnonymousNotifiable, ConfirmEmailChange::class, fn (ConfirmEmailChange $notification, array $channels, AnonymousNotifiable $notifiable): bool => $notifiable->routes['mail'] === 'new@example.com');

    Notification::assertNotSentTo($user, ConfirmEmailChange::class);

    expect($profileService->confirmEmailChange($user, 'new@example.com'))
        ->toBeTrue()
        ->and($user->fresh()?->email)
        ->toBe('new@example.com')
        ->and($user->fresh()?->hasVerifiedEmail())
        ->toBeTrue();

    Notification::assertSentTo(new AnonymousNotifiable, EmailChanged::class, fn (EmailChanged $notification, array $channels, AnonymousNotifiable $notifiable): bool => $notifiable->routes['mail'] === 'old@example.com' && $notification->reclaimUrl !== null);

    Notification::assertNotSentTo($user, VerifyEmail::class);
});

it('needs a recent identity confirmation to change the email address', function (): void {
    Notification::fake();

    $user = User::factory()->create(['email' => 'old@example.com']);

    expect(fn (): mixed => App::make(ProfileService::class)->update($user, ['name' => $user->name, 'email' => 'new@example.com']))
        ->toThrow(ValidationException::class, 'Confirm it’s you before changing your email address.');

    expect($user->fresh()?->pending_email)->toBeNull();

    Notification::assertNothingSent();
});

it('applies the change from the email change link', function (): void {
    $user = User::factory()
        ->create([
            'pending_email' => 'new@example.com',
        ]);

    $url = emailChangeUrl($user, 'new@example.com');

    Route::get('/email/change/{user}', ConfirmEmailChangeController::class)
        ->middleware('signed')
        ->name('email.change.confirm');

    $this->actingAs($user)
        ->get($url)
        ->assertRedirect(URL::route('profile.edit', [
            'email_changed' => 1,
        ]));

    expect($user->fresh()?->email)->toBe('new@example.com');
});

it('sends a guest from the email change link to sign in and changes nothing', function (): void {
    $user = User::factory()
        ->create([
            'pending_email' => 'new@example.com',
        ]);

    $url = emailChangeUrl($user, 'new@example.com');

    Route::get('/email/change/{user}', ConfirmEmailChangeController::class)
        ->name('email.change.confirm');

    $this->get($url)
        ->assertRedirect(URL::route('login'))
        ->assertSessionHas('url.intended', $url);

    expect($user->fresh()?->email)->not->toBe('new@example.com');
});

it('changes nothing from the email change link when another account is signed in', function (): void {
    $user = User::factory()
        ->create([
            'pending_email' => 'new@example.com',
        ]);

    $url = emailChangeUrl($user, 'new@example.com');

    Route::get('/email/change/{user}', ConfirmEmailChangeController::class)
        ->name('email.change.confirm');

    $this->actingAs(User::factory()->create())
        ->get($url)
        ->assertRedirect(URL::route('profile.edit', [
            'email_change_failed' => 1,
        ]));

    expect($user->fresh()?->email)->not->toBe('new@example.com');
});

it('refuses the email change link without a valid signature, even on an unsigned route', function (): void {
    $user = User::factory()
        ->create([
            'pending_email' => 'new@example.com',
        ]);

    Route::get('/email/change/{user}', ConfirmEmailChangeController::class)
        ->name('email.change.confirm');

    $this->get(URL::route('email.change.confirm', [
        'user' => $user->identifier(),
        'email' => 'new@example.com',
    ]))
        ->assertForbidden();

    expect($user->fresh()?->email)->not->toBe('new@example.com');
});

it('refuses the verify email link without a valid signature, even on an unsigned route', function (): void {
    $user = User::factory()
        ->unverified()
        ->create();

    Route::get('/email/verify/{user}/{hash}', VerifyEmailController::class)
        ->middleware('auth')
        ->name('verification.verify');

    $this->actingAs($user)
        ->get(URL::route('verification.verify', [
            'user' => $user->identifier(),
            'hash' => sha1($user->email),
        ]))
        ->assertForbidden();

    expect($user->fresh()?->hasVerifiedEmail())->toBeFalse();
});

it('lets the owner verify a number left pending on another account', function (): void {
    Notification::fake();

    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);

    User::factory()
        ->create([
            'pending_phone' => '+358401234567',
        ]);

    $owner = User::factory()
        ->create();

    $profileService = App::make(ProfileService::class);

    $this->confirmIdentity($owner, ConfirmationMethod::Password);

    $profileService->update($owner, [
        'name' => $owner->name,
        'email' => $owner->email,
        'phone' => '+358401234567',
    ]);

    $profileService->verifyPhone($owner, $sms->lastCode());

    expect($owner->fresh()?->phone)->toBe('+358401234567');
});

it('sends no verification email when the sign-up is rolled back', function (): void {
    Notification::fake();

    $user = User::factory()
        ->unverified()
        ->create();

    try {
        DB::transaction(function () use ($user): void {
            $user->sendEmailVerificationNotification();

            throw new RuntimeException('Setting up the account failed.');
        });
    } catch (RuntimeException) {
    }

    Notification::assertNothingSent();
});

function changeEmailAndGetReclaimUrl(User $user): string
{
    Notification::fake();

    updateColumns($user, [
        'pending_email' => 'new@example.com',
    ]);

    App::make(ProfileService::class)->confirmEmailChange($user, 'new@example.com');

    $reclaimUrl = null;

    Notification::assertSentTo(new AnonymousNotifiable, EmailChanged::class, function (EmailChanged $notification) use (&$reclaimUrl): bool {
        $reclaimUrl = $notification->reclaimUrl;

        return true;
    });

    Route::post('/account/reclaim/{user}', ReclaimAccountController::class);

    return (string) $reclaimUrl;
}

it('gives only the old address a link to reclaim the account', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    changeEmailAndGetReclaimUrl($user);

    Notification::assertSentTo(new AnonymousNotifiable, EmailChanged::class, fn (EmailChanged $notification): bool => $notification->reclaimUrl !== null);

    Notification::assertSentTo($user, EmailChanged::class, fn (EmailChanged $notification): bool => $notification->reclaimUrl === null);
});

it('keeps the owner\'s two-factor with new recovery codes on reclaiming, and removes passkeys and the phone', function (): void {
    Date::setTestNow(Date::now()->subDay());

    $user = User::factory()
        ->withPhone()
        ->withTwoFactor()
        ->create([
            'email' => 'old@example.com',
        ]);

    $device = DeviceSession::factory()
        ->for($user)
        ->create();

    Passkey::factory()
        ->for($user)
        ->create([
            'name' => 'The owner\'s',
        ]);

    $rememberToken = $user->remember_token;

    $recoveryCodes = $user->two_factor_recovery_codes;

    Date::setTestNow(Date::now()->addDay());

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    $this->post($reclaimUrl)
        ->assertRedirect(URL::route('password.request', [
            'account_reclaimed' => 1,
            'two_factor_kept' => 1,
        ]));

    $user = $user->fresh();

    expect($user)
        ->email->toBe('old@example.com')
        ->email_verified_at->not->toBeNull()
        ->remember_token->not->toBe($rememberToken)
        ->phone->toBeNull()
        ->two_factor_secret->not->toBeNull()
        ->and($user?->two_factor_recovery_codes)
        ->not->toBe($recoveryCodes)
        ->and(Hash::check('password', (string) $user?->password))
        ->toBeFalse()
        ->and(
            DeviceSession::query()
                ->whereKey($device->getKey())
                ->exists(),
        )
        ->toBeFalse()
        ->and(
            DB::table('passkeys')
                ->where('user_id', $user?->getKey())
                ->exists(),
        )
        ->toBeFalse();
});

it('removes what was added after the change when the account is reclaimed', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    Date::setTestNow(Date::now()->addMinute());

    updateColumns($user->fresh(), [
        'phone' => '+358401234567',
        'phone_verified_at' => Date::now(),
        'two_factor_secret' => Crypt::encryptString('TESTSECRET234567'),
        'two_factor_confirmed_at' => Date::now(),
    ]);

    Passkey::factory()
        ->for($user)
        ->create([
            'name' => 'Added by someone else',
        ]);

    Event::fake([AccountReclaimedEvent::class]);

    $this->post($reclaimUrl)->assertRedirect();

    expect($user->fresh())
        ->phone->toBeNull()
        ->two_factor_secret->toBeNull()
        ->and(
            DB::table('passkeys')
                ->where('user_id', $user->getKey())
                ->exists(),
        )
        ->toBeFalse();

    Event::assertDispatched(AccountReclaimedEvent::class, fn (AccountReclaimedEvent $event): bool => $event->removed === ['phone', 'two_factor', 'passkeys']);
});

it('says when two-factor was turned off while someone else had the account on reclaiming', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    Date::setTestNow(Date::now()->addMinute());

    App::make(TwoFactorService::class)->forceDisable($user->fresh());

    $this->post($reclaimUrl)
        ->assertRedirect(URL::route('password.request', [
            'account_reclaimed' => 1,
            'two_factor_removed' => 1,
        ]));
});

it('still accepts a reclaim link after a second email change', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    updateColumns($user, [
        'email' => 'newer@example.com',
    ]);

    $this->post($reclaimUrl)
        ->assertRedirect(URL::route('password.request', [
            'account_reclaimed' => 1,
        ]));

    expect($user->fresh()?->email)->toBe('old@example.com');
});

it('doesn\'t reclaim an account when another account has the old address', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $this->post($reclaimUrl)
        ->assertRedirect(URL::route('login', [
            'account_reclaim_failed' => 1,
        ]));

    expect($user->fresh()?->email)->toBe('new@example.com');
});

it('refuses the reclaim link without a valid signature', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    $this->post(str_replace('old%40example.com', 'attacker%40example.com', $reclaimUrl))
        ->assertForbidden();

    expect($user->fresh()?->email)->toBe('new@example.com');
});

it('counts an email address in another case as taken', function (): void {
    $taken = User::factory()
        ->create([
            'email' => 'aino@example.fi',
        ]);

    $this->actingAs(User::factory()->create());

    $passes = Validator::make([
        'email' => 'AINO@example.fi',
    ], [
        'email' => [new NotTakenByAnotherUser(['email'])],
    ])->passes();

    expect($passes)
        ->toBeFalse()
        ->and($taken->email)
        ->toBe('aino@example.fi');
});

it('cancels a deletion scheduled meanwhile on reclaiming the account, and tells the replaced address', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    App::make(AccountDeletionService::class)->schedule($user->fresh());

    $this->post($reclaimUrl);

    expect($user->fresh()?->deletion_scheduled_at)->toBeNull();

    Notification::assertSentTo(new AnonymousNotifiable, AccountReclaimed::class, fn (AccountReclaimed $notification, array $channels, AnonymousNotifiable $notifiable): bool => $notifiable->routes['mail'] === 'new@example.com');
});

it('changes nothing when a reclaim link is used again', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    $this->post($reclaimUrl);

    updateColumns($user->fresh(), ['password' => 'chosen-after-reclaiming']);

    $this->actingAs($user->fresh());

    $this->post($reclaimUrl)
        ->assertRedirect(URL::route('profile.edit'));

    expect(Hash::check('chosen-after-reclaiming', (string) $user->fresh()?->password))
        ->toBeTrue()
        ->and(Auth::check())
        ->toBeTrue();
});

it('refuses a phone number not in international format on a profile save', function (): void {
    $user = User::factory()
        ->create();

    App::make(ProfileService::class)->update($user, [
        'name' => $user->name,
        'email' => $user->email,
        'phone' => '0401234567',
    ]);
})
    ->throws(ValidationException::class, 'international format');

it('lets NotTakenByAnotherUser ignore a given account, or nobody', function (): void {
    $administrator = User::factory()->create(['email' => 'administrator@example.com']);

    $otherUser = User::factory()->create(['email' => 'other@example.com']);

    Auth::login($administrator);

    $passes = fn (string $email, NotTakenByAnotherUser $rule): bool => Validator::make(['email' => $email], ['email' => [$rule]])->passes();

    expect($passes('administrator@example.com', new NotTakenByAnotherUser(['email'])))
        ->toBeTrue()
        ->and($passes('administrator@example.com', NotTakenByAnotherUser::ignoringNobody(['email'])))
        ->toBeFalse()
        ->and($passes('other@example.com', new NotTakenByAnotherUser(['email'], ignore: $otherUser)))
        ->toBeTrue()
        ->and($passes('administrator@example.com', new NotTakenByAnotherUser(['email'], ignore: $otherUser)))
        ->toBeFalse();
});

it('still secures the account on reclaiming when the address was changed back first', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    updateColumns($user->fresh(), ['pending_email' => 'old@example.com']);

    App::make(ProfileService::class)->confirmEmailChange($user->fresh(), 'old@example.com');

    expect($user->fresh()?->email)->toBe('old@example.com');

    $this->post($reclaimUrl);

    expect(Hash::check('password', (string) $user->fresh()?->password))
        ->toBeFalse()
        ->and($user->fresh()?->hasVerifiedEmail())
        ->toBeTrue();
});

it('keeps the old address for the account until the reclaim link expires', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    changeEmailAndGetReclaimUrl($user);

    expect(User::emailIsInUse('old@example.com'))
        ->toBeTrue()
        ->and(Validator::make(['email' => 'old@example.com'], ['email' => [NotTakenByAnotherUser::ignoringNobody(['email'])]])->fails())
        ->toBeTrue();

    $this->travel(8)->days();

    expect(User::emailIsInUse('old@example.com'))->toBeFalse();
});

it('refuses registering with an address kept for a reclaim', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    changeEmailAndGetReclaimUrl($user);

    App::make(RegistrationService::class)->register([
        'name' => 'Mallory',
        'email' => 'old@example.com',
        'password' => 'password',
    ], false, Request::instance());
})
    ->throws(ValidationException::class, 'already has an account');

it('changes nothing from a reclaim link whose address is no longer kept for the account', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    DB::table('reclaimable_emails')->delete();

    $this->post($reclaimUrl)
        ->assertRedirect(URL::route('login', ['account_reclaim_failed' => 1]));

    expect(Hash::check('password', (string) $user->fresh()?->password))->toBeTrue();
});

it('ends the links of addresses the account moved to afterwards on reclaiming', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'a@example.com',
        ]);

    $linkA = changeEmailAndGetReclaimUrl($user);

    $user = $user->fresh();

    updateColumns($user, ['pending_email' => 'c@example.com']);

    Notification::fake();

    App::make(ProfileService::class)->confirmEmailChange($user, 'c@example.com');

    $linkB = null;

    Notification::assertSentTo(new AnonymousNotifiable, EmailChanged::class, function (EmailChanged $notification) use (&$linkB): bool {
        $linkB = $notification->reclaimUrl;

        return true;
    });

    $this->post($linkA)->assertRedirect();

    expect($user->fresh()?->email)->toBe('a@example.com');

    $this->post((string) $linkB)
        ->assertRedirect(URL::route('login', ['account_reclaim_failed' => 1]));

    expect($user->fresh()?->email)->toBe('a@example.com');
});

it('lets NotTakenByAnotherUser pass an empty value', function (): void {
    User::factory()->create(['phone' => null]);

    expect(Validator::make(['phone' => null], ['phone' => [new NotTakenByAnotherUser(['phone'])]])->passes())->toBeTrue();
});

it('removes passkeys when securing an account, even with passkeys switched off', function (): void {
    $user = User::factory()->create();

    Passkey::factory()
        ->for($user)
        ->create([
            'name' => 'Added by someone else',
        ]);

    Config::set('haztakki-auth.features.passkeys', false);

    App::make(AccountSecurityService::class)->secureAccount($user, SignOutReason::AccountReclaimed);

    expect(
        DB::table('passkeys')
            ->where('user_id', $user->getKey())
            ->exists(),
    )->toBeFalse();
});

it('needs a recent identity confirmation to add a phone number', function (): void {
    $user = User::factory()->create();

    App::make(ProfileService::class)->update($user, [
        'name' => $user->name,
        'email' => $user->email,
        'phone' => '+358401234567',
    ]);
})
    ->throws(ValidationException::class, 'Confirm it');

it('gives each address an account is changed away from a link and keeps it', function (): void {
    $user = User::factory()->create(['email' => 'first@example.com']);

    changeEmailAndGetReclaimUrl($user);

    updateColumns($user->fresh(), ['pending_email' => 'third@example.com']);

    App::make(ProfileService::class)->confirmEmailChange($user->fresh(), 'third@example.com');

    Notification::assertSentTo(new AnonymousNotifiable, EmailChanged::class, fn (EmailChanged $notification, array $channels, AnonymousNotifiable $notifiable): bool => $notifiable->routes['mail'] === 'new@example.com' && $notification->reclaimUrl !== null);

    expect(User::emailIsInUse('first@example.com'))
        ->toBeTrue()
        ->and(User::emailIsInUse('new@example.com'))
        ->toBeTrue();
});

it('needs a phone number to remove one', function (): void {
    App::make(ProfileService::class)->requestPhoneRemoval(User::factory()->create());
})
    ->throws(ValidationException::class, 'no phone number to remove');

it('creates no account when registering with a remember choice that isn\'t configured', function (): void {
    expect(fn (): mixed => App::make(RegistrationService::class)->register([
        'name' => 'Ada Lovelace',
        'email' => 'ada@example.com',
        'password' => 'password',
    ], 'fortnight', Request::instance()))->toThrow(ValidationException::class);

    expect(
        User::query()
            ->where('email', 'ada@example.com')
            ->exists(),
    )->toBeFalse();
});

it('finishes a reclaim that failed part-way from the same link', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    $this->partialMock(
        AccountSecurityService::class,
        fn (MockInterface $mock): mixed => $mock->shouldReceive('secureReclaimedAccount')
            ->once()
            ->andThrow(new RuntimeException('Cache is down')),
    );

    $this->withoutExceptionHandling();

    expect(fn (): mixed => $this->post($reclaimUrl))->toThrow(RuntimeException::class);

    App::forgetInstance(AccountSecurityService::class);

    App::forgetInstance(ProfileService::class);

    $this->post($reclaimUrl)->assertRedirect();

    expect(Hash::check('password', (string) $user->fresh()?->password))->toBeFalse();
});

it('removes a phone number with the code sent to it and says so', function (): void {
    Notification::fake();

    $sms = $this->fakeSms();

    $user = User::factory()
        ->create([
            'phone' => '+358401234567',
            'phone_verified_at' => Date::now(),
        ]);

    App::make(ProfileService::class)->requestPhoneRemoval($user);

    expect($user->fresh()?->phone)->toBe('+358401234567');

    App::make(ProfileService::class)->verifyPhone($user->fresh(), $sms->lastCode());

    expect($user->fresh()?->phone)
        ->toBeNull()
        ->and($user->fresh()?->pending_phone_removal)
        ->toBeFalse();

    Notification::assertSentTo($user, PhoneChanged::class, fn (PhoneChanged $notification): bool => $notification->change === PhoneChange::Removed);
});

it('cancels a pending email or phone change', function (): void {
    Notification::fake();

    $user = User::factory()
        ->create([
            'pending_email' => 'new@example.com',
            'pending_phone' => '+358401234567',
        ]);

    expect(App::make(ProfileService::class)->cancelEmailChange($user))
        ->toBeTrue()
        ->and(App::make(ProfileService::class)->cancelPhoneChange($user))
        ->toBeTrue()
        ->and($user->fresh()?->pending_email)
        ->toBeNull()
        ->and($user->fresh()?->pending_phone)
        ->toBeNull()
        ->and($user->fresh()?->cancelEmailChange())
        ->toBeFalse()
        ->and($user->fresh()?->cancelPhoneChange())
        ->toBeFalse();

    Notification::assertSentTo($user, EmailChangeCancelled::class);

    Notification::assertSentTo($user, PhoneChangeCancelled::class);
});

it('verifies only the account a verify email link is for', function (string $case): void {
    Event::fake([Verified::class]);

    $user = User::factory()
        ->unverified()
        ->create();

    Route::get('/email/verify/{user}/{hash}', VerifyEmailController::class)
        ->middleware('auth')
        ->name('verification.verify');

    App::make('router')
        ->getRoutes()
        ->refreshNameLookups();

    $url = App::make(AuthEmailService::class)->verificationUrl($user);

    if ($case === 'own') {
        $this->actingAs($user)
            ->get($url)
            ->assertRedirect();

        expect($user->fresh()?->hasVerifiedEmail())->toBeTrue();

        Event::assertDispatched(Verified::class);

        return;
    }

    if ($case === 'another account') {
        $this->actingAs(
            User::factory()
                ->unverified()
                ->create(),
        )
            ->get($url)
            ->assertForbidden();
    } else {
        updateColumns($user, ['email' => 'changed@example.com']);

        $this->actingAs($user->fresh())
            ->get($url)
            ->assertForbidden();
    }

    expect($user->fresh()?->hasVerifiedEmail())->toBeFalse();
})
    ->with(['own', 'another account', 'address changed since']);

it('removes a passkey and phone added before the email change on reclaiming', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    updateColumns($user, ['phone' => '+358401234567', 'phone_verified_at' => Date::now()]);

    Passkey::factory()
        ->for($user)
        ->create([
            'name' => 'Added before the change',
        ]);

    Date::setTestNow(Date::now()->addMinute());

    $reclaimUrl = changeEmailAndGetReclaimUrl($user->fresh());

    $this->post($reclaimUrl)->assertRedirect();

    expect($user->fresh()?->phone)
        ->toBeNull()
        ->and(
            DB::table('passkeys')
                ->where('user_id', $user->getKey())
                ->exists(),
        )
        ->toBeFalse();
});

it('doesn\'t say two-factor was turned off on reclaiming when the account never had it', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    Date::setTestNow(Date::now()->addMinute());

    updateColumns($user->fresh(), [
        'two_factor_secret' => Crypt::encryptString('TESTSECRET234567'),
        'two_factor_confirmed_at' => Date::now(),
    ]);

    App::make(TwoFactorService::class)->forceDisable($user->fresh());

    $this->post($reclaimUrl)
        ->assertRedirect(URL::route('password.request', [
            'account_reclaimed' => 1,
        ]));
});

it('says it\'s already done when a second reclaim with the same link comes from a copy loaded before the first', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    changeEmailAndGetReclaimUrl($user);

    $first = $user->fresh();

    $second = $user->fresh();

    expect(App::make(ProfileService::class)->reclaimAccount($first, 'old@example.com'))
        ->toBe(ReclaimResult::Reclaimed)
        ->and(App::make(ProfileService::class)->reclaimAccount($second, 'old@example.com'))
        ->toBe(ReclaimResult::AlreadyReclaimed);
});

it('sends nothing to an address that was never verified when changing away from it, and keeps nothing for it', function (): void {
    Notification::fake();

    $user = User::factory()
        ->unverified()
        ->create(['email' => 'jon@gmial.com']);

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    App::make(ProfileService::class)->update($user, ['name' => $user->name, 'email' => 'jon@gmail.com']);

    expect($user->fresh())
        ->email->toBe('jon@gmial.com')
        ->pending_email->toBe('jon@gmail.com');

    App::make(ProfileService::class)->confirmEmailChange($user->fresh(), 'jon@gmail.com');

    expect($user->fresh())
        ->email->toBe('jon@gmail.com')
        ->and($user->fresh()?->hasVerifiedEmail())
        ->toBeTrue()
        ->and(
            DB::table('reclaimable_emails')
                ->where('user_id', $user->getKey())
                ->exists(),
        )
        ->toBeFalse();

    Notification::assertNotSentTo(new AnonymousNotifiable, EmailChanged::class);

    Notification::assertSentTo($user, EmailChanged::class);
});

it('counts the signed-in person too with NotTakenByAnotherUser::ignoringNobody', function (): void {
    $administrator = User::factory()->create(['email' => 'administrator@example.com']);

    $this->actingAs($administrator);

    expect(Validator::make(['email' => 'administrator@example.com'], ['email' => [NotTakenByAnotherUser::ignoringNobody(['email'])]])->passes())
        ->toBeFalse()
        ->and(Validator::make(['email' => 'administrator@example.com'], ['email' => [new NotTakenByAnotherUser(['email'])]])->passes())
        ->toBeTrue();
});

it('refuses a profile save loaded before a reclaim, so it can\'t ask for another address', function (): void {
    $user = User::factory()->create(['email' => 'old@example.com']);

    changeEmailAndGetReclaimUrl($user);

    $stale = $user->fresh();

    App::make(ProfileService::class)->reclaimAccount($user->fresh(), 'old@example.com');

    $this->confirmIdentity($stale, ConfirmationMethod::Password);

    expect(fn (): mixed => App::make(ProfileService::class)->update($stale, ['name' => $stale->name, 'email' => 'attacker@example.com']))
        ->toThrow(ValidationException::class, 'Your account has just changed. Please try again.')
        ->and($user->fresh())
        ->email->toBe('old@example.com')
        ->pending_email->toBeNull();
});

it('changes nothing when an email change is confirmed on a copy loaded before a reclaim', function (): void {
    $user = User::factory()->create(['email' => 'old@example.com']);

    changeEmailAndGetReclaimUrl($user);

    updateColumns($user->fresh(), ['pending_email' => 'attacker@example.com']);

    $stale = $user->fresh();

    App::make(ProfileService::class)->reclaimAccount($user->fresh(), 'old@example.com');

    expect(App::make(ProfileService::class)->confirmEmailChange($stale, 'attacker@example.com'))
        ->toBeFalse()
        ->and($user->fresh()?->email)
        ->toBe('old@example.com');
});

it('adds nothing when a phone code is checked on a copy loaded before a reclaim', function (): void {
    Notification::fake();

    $sms = $this->fakeSms();

    $user = User::factory()->create(['email' => 'old@example.com']);

    changeEmailAndGetReclaimUrl($user);

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    App::make(ProfileService::class)->update($user->fresh(), ['name' => $user->name, 'email' => 'new@example.com', 'phone' => '+358401234567']);

    $stale = $user->fresh();

    App::make(ProfileService::class)->reclaimAccount($user->fresh(), 'old@example.com');

    expect(fn (): mixed => App::make(ProfileService::class)->verifyPhone($stale, (string) $sms->lastCode()))
        ->toThrow(ValidationException::class)
        ->and($user->fresh()?->phone)
        ->toBeNull();
});

it('still tells the replaced address when a reclaim is finished after a failed attempt', function (): void {
    $user = User::factory()->create(['email' => 'old@example.com']);

    $reclaimUrl = changeEmailAndGetReclaimUrl($user);

    $this->partialMock(
        AccountSecurityService::class,
        fn (MockInterface $mock): mixed => $mock->shouldReceive('secureReclaimedAccount')
            ->once()
            ->andThrow(new RuntimeException('Cache is down')),
    );

    expect(fn (): mixed => App::make(ProfileService::class)->reclaimAccount($user->fresh(), 'old@example.com'))->toThrow(RuntimeException::class);

    expect($user->fresh()?->email)->toBe('new@example.com');

    App::forgetInstance(AccountSecurityService::class);

    App::forgetInstance(ProfileService::class);

    Event::fake([AccountReclaimedEvent::class]);

    App::make(ProfileService::class)->reclaimAccount($user->fresh(), 'old@example.com');

    Notification::assertSentTo(new AnonymousNotifiable, AccountReclaimed::class, fn (AccountReclaimed $notification, array $channels, AnonymousNotifiable $notifiable): bool => $notifiable->routes['mail'] === 'new@example.com');

    Event::assertDispatchedTimes(AccountReclaimedEvent::class, 1);
});

it('says two-factor was removed on reclaiming when the owner set it up after an earlier change of their own, and someone else turned it off', function (): void {
    Notification::fake();

    $user = User::factory()->create(['email' => 'owner@example.com']);

    $profileService = App::make(ProfileService::class);

    updateColumns($user, ['pending_email' => 'second@example.com']);

    $profileService->confirmEmailChange($user->fresh(), 'second@example.com');

    updateColumns($user->fresh(), ['pending_email' => 'owner@example.com']);

    $profileService->confirmEmailChange($user->fresh(), 'owner@example.com');

    Date::setTestNow(Date::now()->addMinute());

    updateColumns($user->fresh(), [
        'two_factor_secret' => Crypt::encryptString('TESTSECRET234567'),
        'two_factor_confirmed_at' => Date::now(),
    ]);

    Date::setTestNow(Date::now()->addMinute());

    updateColumns($user->fresh(), ['pending_email' => 'attacker@example.com']);

    $profileService->confirmEmailChange($user->fresh(), 'attacker@example.com');

    App::make(TwoFactorService::class)->forceDisable($user->fresh());

    expect($profileService->reclaimAccount($user->fresh(), 'owner@example.com'))->toBe(ReclaimResult::ReclaimedTwoFactorRemoved);
});

it('says only what always happens in the email to a replaced address', function (): void {
    $html = (string) (new AccountReclaimed('owner@example.com'))
        ->toMail(new AnonymousNotifiable)
        ->render();

    expect($html)
        ->toContain('reclaimed by its previous email address')
        ->toContain('its password was replaced')
        ->not->toContain('two-factor');
});

it('says which kind of value is taken with NotTakenByAnotherUser', function (): void {
    User::factory()
        ->withPhone()
        ->create(['email' => 'taken@example.com']);

    $errors = fn (string $column, string $value): array => Validator::make([$column => $value], [$column => [new NotTakenByAnotherUser([$column])]])
        ->errors()
        ->all();

    expect($errors('email', 'taken@example.com'))
        ->toBe(['That email address already has an account.'])
        ->and($errors('phone', '+358401234567'))
        ->toBe(['That phone number is already in use.']);
});

it('refuses a phone number with a trailing newline', function (): void {
    expect(PhoneNumber::isValid("+358401234567\n"))
        ->toBeFalse()
        ->and(PhoneNumber::isValid('+358401234567'))
        ->toBeTrue();
});

it('returns the person from profile changes, changed in place, with no need to refresh them', function (): void {
    Notification::fake();

    $sms = $this->fakeSms();

    $user = User::factory()
        ->create([
            'phone' => '+358401234567',
            'phone_verified_at' => Date::now(),
        ]);

    $profileService = App::make(ProfileService::class);

    expect($profileService->update($user, ['name' => 'Grace', 'email' => $user->email]))
        ->toBe($user)
        ->name->toBe('Grace');

    expect($profileService->requestPhoneRemoval($user))
        ->toBe($user)
        ->pending_phone_removal->toBeTrue();

    expect($profileService->verifyPhone($user, $sms->lastCode()))
        ->toBe($user)
        ->phone->toBeNull()
        ->pending_phone_removal->toBeFalse();

    expect($user->getAttributes())->toEqual($user->fresh()?->getAttributes());
});
