<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Http\Controllers\ConfirmEmailChangeController;
use Haztakki\Auth\Http\Controllers\UndoEmailChangeController;
use Haztakki\Auth\Http\Controllers\VerifyEmailController;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Notifications\ConfirmEmailChange;
use Haztakki\Auth\Notifications\EmailChanged;
use Haztakki\Auth\Rules\NotTakenByAnotherUser;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\RegistrationService;
use Haztakki\Auth\Tests\Fixtures\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Auth\Events\Registered;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;

test('registering creates the account, fires Registered and signs in', function () {
    Event::fake([
        Registered::class,
    ]);

    $user = App::make(RegistrationService::class)->register([
        'name' => 'Ada Lovelace',
        'email' => 'ada@example.com',
        'password' => 'password',
    ], Request::instance());

    expect($user)->toBeInstanceOf(User::class)
        ->and(Auth::id())->toBe($user->getKey())
        ->and($user->recognisedDevices()->count())->toBe(1);

    Event::assertDispatched(Registered::class);
});

test('an email change waits for confirmation from the current address', function () {
    Notification::fake();

    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $profileService = App::make(ProfileService::class);

    $profileService->update($user, [
        'name' => $user->name,
        'email' => 'new@example.com',
        'phone' => null,
    ]);

    expect($user->fresh()?->email)->toBe('old@example.com');

    Notification::assertSentTo($user, ConfirmEmailChange::class);

    expect($profileService->confirmEmail($user, 'new@example.com'))->toBeTrue()
        ->and($user->fresh()?->email)->toBe('new@example.com');

    Notification::assertSentTo(new AnonymousNotifiable, EmailChanged::class, fn (EmailChanged $notification, array $channels, AnonymousNotifiable $notifiable): bool => $notifiable->routes['mail'] === 'old@example.com');
});

test('the email change link applies the change', function () {
    $user = User::factory()
        ->create([
            'pending_email' => 'new@example.com',
        ]);

    $url = (new ConfirmEmailChange('new@example.com'))->toMail($user)->actionUrl;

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

test('the email change link sends a guest to sign in and changes nothing', function () {
    $user = User::factory()
        ->create([
            'pending_email' => 'new@example.com',
        ]);

    $url = (new ConfirmEmailChange('new@example.com'))->toMail($user)->actionUrl;

    Route::get('/email/change/{user}', ConfirmEmailChangeController::class)
        ->name('email.change.confirm');

    $this->get($url)
        ->assertRedirect(URL::route('login'))
        ->assertSessionHas('url.intended', $url);

    expect($user->fresh()?->email)->not->toBe('new@example.com');
});

test('the email change link changes nothing when another account is signed in', function () {
    $user = User::factory()
        ->create([
            'pending_email' => 'new@example.com',
        ]);

    $url = (new ConfirmEmailChange('new@example.com'))->toMail($user)->actionUrl;

    Route::get('/email/change/{user}', ConfirmEmailChangeController::class)
        ->name('email.change.confirm');

    $this->actingAs(User::factory()->create())
        ->get($url)
        ->assertRedirect(URL::route('profile.edit', [
            'email_change_failed' => 1,
        ]));

    expect($user->fresh()?->email)->not->toBe('new@example.com');
});

test('the email change link is refused without a valid signature, even on an unsigned route', function () {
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

test('the verify email link is refused without a valid signature, even on an unsigned route', function () {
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

test('a number left pending on another account does not stop its owner verifying it', function () {
    Notification::fake();
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);
    User::factory()
        ->create([
            'pending_phone' => '+358401234567',
        ]);
    $owner = User::factory()
        ->create();
    $profileService = App::make(ProfileService::class);

    $profileService->update($owner, [
        'name' => $owner->name,
        'email' => $owner->email,
        'phone' => '+358401234567',
    ]);
    $profileService->verifyPhone($owner, $sms->lastCode());

    expect($owner->fresh()?->phone)->toBe('+358401234567');
});

test('no verification email goes out when the sign-up is rolled back', function () {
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

/**
 * Changes Ada's address from old@ to new@ and returns the
 * undo link from the email sent to the old address.
 */
function changeEmailAndGetUndoUrl(User $user): string
{
    Notification::fake();

    $user->forceFill([
        'pending_email' => 'new@example.com',
    ])
        ->save();

    App::make(ProfileService::class)->confirmEmail($user, 'new@example.com');

    $undoUrl = null;

    Notification::assertSentTo(new AnonymousNotifiable, EmailChanged::class, function (EmailChanged $notification) use (&$undoUrl): bool {
        $undoUrl = $notification->undoUrl;

        return true;
    });

    Route::post('/email/undo/{user}', UndoEmailChangeController::class);

    return (string) $undoUrl;
}

test('only the old address gets a link to undo an email change', function () {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    changeEmailAndGetUndoUrl($user);

    Notification::assertSentTo(new AnonymousNotifiable, EmailChanged::class, fn (EmailChanged $notification): bool => $notification->undoUrl !== null);
    Notification::assertSentTo($user, EmailChanged::class, fn (EmailChanged $notification): bool => $notification->undoUrl === null);
});

test('undoing an email change takes the account back', function () {
    $user = User::factory()
        ->withPhone()
        ->withTwoFactor()
        ->create([
            'email' => 'old@example.com',
        ]);
    $device = DeviceSession::factory()
        ->for($user)
        ->create();
    DB::table('passkeys')->insert([
        'uuid' => (string) Str::uuid(),
        'user_id' => $user->getKey(),
        'name' => 'Added by someone else',
        'credential_id' => 'credential',
        'credential' => '{}',
    ]);
    $rememberToken = $user->remember_token;

    $undoUrl = changeEmailAndGetUndoUrl($user);

    $this->post($undoUrl)
        ->assertRedirect(URL::route('password.request', [
            'email_change_undone' => 1,
        ]));

    $user = $user->fresh();

    expect($user)
        ->email->toBe('old@example.com')
        ->email_verified_at->not->toBeNull()
        ->remember_token->not->toBe($rememberToken)
        ->phone->toBeNull()
        ->two_factor_secret->toBeNull()
        ->and(Hash::check('password', (string) $user?->password))->toBeFalse()
        ->and(DeviceSession::query()->whereKey($device->getKey())->exists())->toBeFalse()
        ->and(DB::table('passkeys')->where('user_id', $user?->getKey())->exists())->toBeFalse();
});

test('an undo link still works after a second email change', function () {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $undoUrl = changeEmailAndGetUndoUrl($user);

    $user->forceFill([
        'email' => 'newer@example.com',
    ])
        ->save();

    $this->post($undoUrl)
        ->assertRedirect(URL::route('password.request', [
            'email_change_undone' => 1,
        ]));

    expect($user->fresh()?->email)->toBe('old@example.com');
});

test('an email change is not undone when another account has the old address', function () {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $undoUrl = changeEmailAndGetUndoUrl($user);

    User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $this->post($undoUrl)
        ->assertRedirect(URL::route('login', [
            'email_change_undo_failed' => 1,
        ]));

    expect($user->fresh()?->email)->toBe('new@example.com');
});

test('the undo link is refused without a valid signature', function () {
    $user = User::factory()
        ->create([
            'email' => 'old@example.com',
        ]);

    $undoUrl = changeEmailAndGetUndoUrl($user);

    $this->post(str_replace('old%40example.com', 'attacker%40example.com', $undoUrl))
        ->assertForbidden();

    expect($user->fresh()?->email)->toBe('new@example.com');
});

test('an email address in another case counts as taken', function () {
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

    expect($passes)->toBeFalse()
        ->and($taken->email)->toBe('aino@example.fi');
});
