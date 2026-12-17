<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Events\DeviceTokenIssued;
use Haztakki\Auth\Events\SignedInFromNewDevice;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\RecognisedDevice;
use Haztakki\Auth\Models\SecurityEvent;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Services\ConfirmationSession;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\ThrottleService;
use Haztakki\Auth\Services\TrustedDeviceService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request as RequestFacade;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function () {
    Notification::fake();
});

function raceClient(): Client
{
    return new Client('Notes for Android', 'android', '1.0', 'Pixel 9', dpopJkt: (new DpopKey)->thumbprint());
}

function raceRequest(): Request
{
    return Request::create('https://example.test/api/sign-in', 'POST', server: ['REMOTE_ADDR' => '10.0.0.1']);
}

/**
 * Accepts any two-factor code, changing the password in another request on the way, as a
 * reset finishing between the code being checked and the sign-in being saved would.
 */
function raceTwoFactorChangingPassword(): void
{
    App::bind(TwoFactorService::class, fn () => new class(App::make(Google2FA::class), App::make(ThrottleService::class), App::make(TrustedDeviceService::class), App::make(ConfirmationSession::class)) extends TwoFactorService
    {
        public function verifyCodeOrRecoveryCode(Haztakki\Auth\Models\User $user, string $code): bool
        {
            User::query()
                ->whereKey($user->getKey())
                ->update(['password' => Hash::make('changed-elsewhere-123')]);

            return true;
        }
    });
}

test('an application sign-in that fails part-way sends no alert and tells no listener', function () {
    $user = User::factory()->create();
    $heard = [];

    Event::listen([DeviceTokenIssued::class, SignedInFromNewDevice::class], function (object $event) use (&$heard): void {
        $heard[] = $event::class;
    });

    // The last step of the sign-in fails, after the token, the device, and the alert.
    Event::listen('eloquent.creating: '.SecurityEvent::class, fn () => throw new RuntimeException('Log failed'));

    expect(fn () => App::make(SignInService::class)
        ->forClient(raceClient())
        ->signInWithoutChallenge($user, null, raceRequest()))
        ->toThrow(RuntimeException::class);

    expect($heard)
        ->toBe([])
        ->and(DeviceSession::query()->count())
        ->toBe(0);

    Notification::assertNotSentTo($user, UnrecognisedSignIn::class);
});

test('an application sign-in that is saved tells its listeners and sends its alert', function () {
    $user = User::factory()->create();
    $heard = [];

    Event::listen([DeviceTokenIssued::class, SignedInFromNewDevice::class], function (object $event) use (&$heard): void {
        $heard[] = $event::class;
    });

    $signIn = App::make(SignInService::class)
        ->forClient(raceClient())
        ->signInWithoutChallenge($user, null, raceRequest());

    expect($signIn->result)
        ->toBe(SignInResult::SignedIn)
        ->and($heard)
        ->toBe([DeviceTokenIssued::class, SignedInFromNewDevice::class]);

    Notification::assertSentToTimes($user, UnrecognisedSignIn::class, 1);
});

test('a browser two-factor challenge whose password changed on the way signs no one in', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    expect(App::make(SignInService::class)->attemptPassword($user->email, 'password', false, RequestFacade::instance()))
        ->toBe(SignInResult::TwoFactorRequired);

    raceTwoFactorChangingPassword();

    expect(fn () => App::make(SignInService::class)->completeTwoFactorChallenge('123456', RequestFacade::instance()))
        ->toThrow(ValidationException::class, 'This sign-in has expired. Please sign in again.');

    expect(Auth::check())
        ->toBeFalse()
        ->and(App::make(SignInService::class)->twoFactorChallengedUser())
        ->toBeNull();

    Notification::assertNotSentTo($user, UnrecognisedSignIn::class);
});

test('a browser sign-in whose password changed since it was checked signs no one in', function () {
    $user = User::factory()->create();

    User::query()
        ->whereKey($user->getKey())
        ->update(['password' => Hash::make('changed-elsewhere-123')]);

    expect(fn () => App::make(SignInService::class)->signInWithoutChallenge($user, false, RequestFacade::instance()))
        ->toThrow(ValidationException::class);

    expect(Auth::check())->toBeFalse();
});

test('a browser two-factor challenge still signs in', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, RequestFacade::instance());

    App::make(SignInService::class)->completeTwoFactorChallenge((new Google2FA)->getCurrentOtp('TESTSECRET234567'), RequestFacade::instance());

    expect(Auth::user()?->is($user))->toBeTrue();
});

test('a browser sign-in that fails part-way leaves no one signed in and sets no cookie', function () {
    $user = User::factory()->create();

    RecognisedDevice::saving(function (): void {
        throw new RuntimeException('The database went away.');
    });

    expect(fn () => App::make(SignInService::class)->signInWithoutChallenge($user, true, RequestFacade::instance()))
        ->toThrow(RuntimeException::class);

    expect(Auth::check())
        ->toBeFalse()
        ->and(Cookie::getQueuedCookies())
        ->toBe([])
        ->and(DeviceSession::query()->count())
        ->toBe(0);
});

test('a password sign-in that loses the race says so under the email', function () {
    $user = User::factory()->create();

    User::query()
        ->whereKey($user->getKey())
        ->update(['password' => Hash::make('changed-elsewhere-123')]);

    try {
        App::make(SignInService::class)->beginSignIn($user, false, RequestFacade::instance(), FirstFactor::Password);

        $this->fail('The sign-in should have expired.');
    } catch (ValidationException $exception) {
        expect($exception->errors())->toHaveKey('email');
    }

    expect(Auth::check())->toBeFalse();
});
