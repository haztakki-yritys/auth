<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Events\SignedInFromNewDevice;
use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Services\ClientSignInService;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\InvitationService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\RegistrationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TrustedDeviceService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\ClientSignIn;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;

beforeEach(function (): void {
    Notification::fake();

    $this->key = new DpopKey;
});

function applicationClient(?DpopKey $key = null, ?string $deviceKey = null, ?string $trustKey = null): Client
{
    return new Client('Notes for Android', 'android', '1.0', 'Pixel 9', $deviceKey, $trustKey, ($key ?? test()->key)->thumbprint());
}

function applicationSignIn(?Client $client = null): ClientSignInService
{
    return App::make(SignInService::class)->forClient($client ?? applicationClient());
}

it('gives an application a token, a device key, and no session on a password sign-in', function (): void {
    $user = User::factory()->create();

    $signIn = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    expect($signIn->result)
        ->toBe(SignInResult::SignedIn)
        ->and($signIn->token?->device->isToken())
        ->toBeTrue()
        ->and($signIn->token?->device->isBound())
        ->toBeTrue()
        ->and($signIn->token?->device->client_name)
        ->toBe('Notes for Android')
        ->and($signIn->deviceKey)
        ->toStartWith('hztd_')
        ->and($signIn->trustKey)
        ->toBeNull()
        ->and(Auth::check())
        ->toBeFalse()
        ->and($user->recognisedDevices()->sole()->device_id)
        ->not->toBe($signIn->deviceKey)
        ->and($signIn->toArray())
        ->toHaveKeys(['result', 'token', 'token_type', 'device', 'device_key'])
        ->and($signIn->toArray()['result'])
        ->toBe('signed_in');
});

it('refuses a wrong password as in the browser', function (): void {
    $user = User::factory()->create();

    applicationSignIn()->attemptPassword($user->email, 'wrong', null, signInRequest());
})
    ->throws(ValidationException::class);

it('gives a token for a sign-in by emailed code or SMS code', function (): void {
    $user = User::factory()
        ->withPhone()
        ->create();

    applicationSignIn()->sendEmailCode($user->email);

    $byEmail = applicationSignIn()->attemptEmailCode($user->email, $this->emailedCode($user), null, signInRequest());

    expect($byEmail->isSignedIn())->toBeTrue();

    $sms = $this->fakeSms();

    applicationSignIn()->sendPhoneCode('+358401234567');

    $bySms = applicationSignIn()->attemptPhoneCode('+358401234567', $sms->lastCode(), null, signInRequest());

    expect($bySms->isSignedIn())
        ->toBeTrue()
        ->and(
            DeviceSession::query()
                ->whereNotNull('token_hash')
                ->count(),
        )
        ->toBe(2);
});

it('challenges two-factor accounts and gives a token once the code finishes the challenge', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    expect($started->result)
        ->toBe(SignInResult::TwoFactorRequired)
        ->and($started->challenge)
        ->toStartWith('hztc_')
        ->and($started->token)
        ->toBeNull()
        ->and(DeviceSession::query()->count())
        ->toBe(0)
        ->and(
            applicationSignIn()
                ->challengedUser($started->challenge)
                ?->is($user),
        )
        ->toBeTrue();

    $finished = applicationSignIn()->completeTwoFactorChallenge($started->challenge, currentOtp(), signInRequest());

    expect($finished->isSignedIn())
        ->toBeTrue()
        ->and($finished->token)
        ->not->toBeNull();
});

it('accepts a challenge only once', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    applicationSignIn()->completeTwoFactorChallenge($started->challenge, 'recovery-code-1', signInRequest());

    expect(fn (): ClientSignIn => applicationSignIn()->completeTwoFactorChallenge($started->challenge, 'recovery-code-2', signInRequest()))
        ->toThrow(ValidationException::class, 'This sign-in has expired');
});

it('ends a challenge after too many wrong codes', function (): void {
    Config::set('haztakki-auth.throttle.enabled', false);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    foreach (range(1, 5) as $attempt) {
        expect(fn (): ClientSignIn => applicationSignIn()->completeTwoFactorChallenge($started->challenge, '000000', signInRequest()))->toThrow(ValidationException::class, 'incorrect');
    }

    expect(fn (): ClientSignIn => applicationSignIn()->completeTwoFactorChallenge($started->challenge, currentOtp(), signInRequest()))
        ->toThrow(ValidationException::class, 'This sign-in has expired');
});

it('lets a challenge expire', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    $this->travel(11)->minutes();

    applicationSignIn()->completeTwoFactorChallenge($started->challenge, currentOtp(), signInRequest());
})
    ->throws(ValidationException::class, 'This sign-in has expired');

it('cancels the sign-in when the password changes part-way through', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    $user->update(['password' => 'a-different-password']);

    applicationSignIn()->completeTwoFactorChallenge($started->challenge, currentOtp(), signInRequest());
})
    ->throws(ValidationException::class, 'This sign-in has expired');

it('refuses a made-up or browser-shaped challenge', function (string $challenge): void {
    applicationSignIn()->completeTwoFactorChallenge($challenge, currentOtp(), signInRequest());
})
    ->throws(ValidationException::class, 'This sign-in has expired')
    ->with([
        'made up' => 'hztc_'.str_repeat('a', 49),
        'empty' => '',
        'a token' => 'hzt_'.str_repeat('a', 49),
    ]);

it('refuses to finish a challenge with a key other than the one it was started with', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    applicationSignIn(applicationClient(new DpopKey))->completeTwoFactorChallenge($started->challenge, currentOtp(), signInRequest());
})
    ->throws(DpopException::class);

it('waits for the emailed code at a device challenge, and skips it with the device key next time', function (): void {
    Config::set('haztakki-auth.features.new_device_verification', true);

    Event::fake([SignedInFromNewDevice::class]);

    $user = User::factory()->create();

    $started = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    expect($started->result)->toBe(SignInResult::DeviceVerificationRequired);

    $finished = applicationSignIn()->completeDeviceVerification($started->challenge, $this->emailedCode($user, OneTimeCodePurpose::NewDevice), signInRequest());

    expect($finished->isSignedIn())
        ->toBeTrue()
        ->and($finished->deviceKey)
        ->toStartWith('hztd_');

    Event::assertDispatchedTimes(SignedInFromNewDevice::class, 1);

    $again = applicationSignIn(applicationClient(deviceKey: $finished->deviceKey))->attemptPassword($user->email, 'password', null, signInRequest());

    expect($again->isSignedIn())
        ->toBeTrue()
        ->and($again->deviceKey)
        ->toBe($finished->deviceKey);

    Event::assertDispatchedTimes(SignedInFromNewDevice::class, 1);
});

it('gives a made-up device key, or another user\'s, the new device check', function (): void {
    Config::set('haztakki-auth.features.new_device_verification', true);

    $otherUser = User::factory()->create();

    $otherKey = applicationSignIn()->signInWithoutChallenge($otherUser, null, signInRequest())->deviceKey;

    $user = User::factory()->create();

    foreach (['hztd_'.str_repeat('x', 49), $otherKey, 'not-a-key'] as $deviceKey) {
        expect(applicationSignIn(applicationClient(deviceKey: $deviceKey))->attemptPassword($user->email, 'password', null, signInRequest())->result)
            ->toBe(SignInResult::DeviceVerificationRequired);
    }
});

it('sends the sign-in alert for a new application sign-in', function (): void {
    $user = User::factory()->create();

    $first = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    Notification::assertSentToTimes($user, UnrecognisedSignIn::class, 1);

    applicationSignIn(applicationClient(deviceKey: $first->deviceKey))->attemptPassword($user->email, 'password', null, signInRequest());

    Notification::assertSentToTimes($user, UnrecognisedSignIn::class, 1);
});

it('skips two-factor with a trust key until it ends', function (): void {
    Config::set('haztakki-auth.features.trusted_devices', true);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    $finished = applicationSignIn()->completeTwoFactorChallenge($started->challenge, currentOtp(), signInRequest(), trustDevice: true);

    expect($finished->trustKey)
        ->toBeString()
        ->and($finished->toArray())
        ->toHaveKey('trust_key');

    $trusted = applicationClient(trustKey: $finished->trustKey);

    expect(
        applicationSignIn($trusted)
            ->attemptPassword($user->email, 'password', null, signInRequest())
            ->isSignedIn(),
    )->toBeTrue();

    $this->travel(31)->days();

    expect(applicationSignIn($trusted)->attemptPassword($user->email, 'password', null, signInRequest())->result)->toBe(SignInResult::TwoFactorRequired);
});

it('ends every trust key when other devices are forgotten', function (): void {
    Config::set('haztakki-auth.features.trusted_devices', true);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $trustKey = App::make(TrustedDeviceService::class)->trustClient($user);

    App::make(TrustedDeviceService::class)->forgetOtherDevices($user->fresh());

    expect(applicationSignIn(applicationClient(trustKey: $trustKey))->attemptPassword($user->email, 'password', null, signInRequest())->result)->toBe(SignInResult::TwoFactorRequired);
});

it('refuses a made-up trust key, another user\'s, or one opened with the APP_KEY', function (): void {
    Config::set('haztakki-auth.features.trusted_devices', true);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $otherUser = User::factory()
        ->withTwoFactor()
        ->create();

    $othersKey = App::make(TrustedDeviceService::class)->trustClient($otherUser);

    $encryptedApplicationKey = Crypt::encrypt(['user' => (string) $user->getKey(), 'until' => Date::now()
        ->addDay()
        ->getTimestamp(), 'signature' => 'x']);

    foreach (['made-up', $othersKey, $encryptedApplicationKey] as $trustKey) {
        expect(App::make(TrustedDeviceService::class)->isTrustedClient($user, $trustKey))->toBeFalse();
    }
});

it('sets when the token ends from the remember choice', function (): void {
    $this->freezeSecond();

    $user = User::factory()->create();

    $day = applicationSignIn()->attemptPassword($user->email, 'password', 'day', signInRequest());

    $none = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    $forever = applicationSignIn()->attemptPassword($user->email, 'password', true, signInRequest());

    expect($day->token?->device->expires_at?->timestamp)
        ->toBe(Date::now()->addDay()->timestamp)
        ->and($day->token?->device->remember_choice)
        ->toBe('day')
        ->and($none->token?->device->expires_at)
        ->toBeNull()
        ->and($forever->token?->device->expires_at)
        ->toBeNull();
});

it('keeps the remember choice through the two-factor challenge', function (): void {
    Date::setTestNow(Date::now()->startOfSecond());

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $started = applicationSignIn()->attemptPassword($user->email, 'password', 'week', signInRequest());

    $finished = applicationSignIn()->completeTwoFactorChallenge($started->challenge, currentOtp(), signInRequest());

    expect($finished->token?->device->expires_at?->timestamp)->toBe(Date::now()->addWeek()->timestamp);
});

it('refuses an application without a DPoP key before checking its password', function (): void {
    $user = User::factory()->create();

    expect(fn (): ClientSignIn => applicationSignIn(new Client('App'))->attemptPassword($user->email, 'password', null, signInRequest()))->toThrow(DpopException::class);

    Config::set('haztakki-auth.tokens.dpop', 'optional');

    expect(
        applicationSignIn(new Client('App'))
            ->attemptPassword($user->email, 'password', null, signInRequest())
            ->token?->type(),
    )->toBe('Bearer');
});

it('refuses to sign an application in while impersonating, or with tokens switched off', function (): void {
    Config::set('haztakki-auth.features.impersonation', true);

    $administrator = User::factory()->create();

    $this->actingAs($administrator);

    App::make(ImpersonationService::class)->start($administrator, User::factory()->create());

    expect(fn (): ClientSignInService => applicationSignIn())->toThrow(ImpersonationException::class);

    Config::set('haztakki-auth.features.api_tokens', false);

    expect(fn (): ClientSignInService => applicationSignIn())->toThrow(FeatureDisabledException::class);
});

it('signs an application in without an alert when it registers', function (): void {
    $signIn = App::make(RegistrationService::class)->registerForClient([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'password' => 'a-long-password',
    ], applicationClient(), null, signInRequest());

    expect($signIn->isSignedIn())
        ->toBeTrue()
        ->and(Auth::check())
        ->toBeFalse();

    Notification::assertNotSentTo(User::query()->sole(), UnrecognisedSignIn::class);
});

it('creates no account when registering from an application without a key', function (): void {
    expect(fn (): ClientSignIn => App::make(RegistrationService::class)->registerForClient([
        'name' => 'Ada',
        'email' => 'ada@example.com',
        'password' => 'a-long-password',
    ], new Client('App'), null, signInRequest()))->toThrow(DpopException::class);

    expect(User::query()->count())->toBe(0);
});

it('signs an application in after a password reset from it, and signs out every other device', function (): void {
    $user = User::factory()->create();

    $otherSignIn = applicationSignIn()->signInWithoutChallenge($user, null, signInRequest());

    $session = DeviceSession::factory()
        ->for($user)
        ->create();

    $signIn = App::make(PasswordService::class)->resetForClient([
        'email' => $user->email,
        'password' => 'a-new-long-password',
        'password_confirmation' => 'a-new-long-password',
        'token' => Password::createToken($user),
    ], applicationClient(), null, signInRequest());

    expect($signIn->isSignedIn())
        ->toBeTrue()
        ->and(
            DeviceSession::query()
                ->pluck('id')
                ->all(),
        )
        ->toBe([$signIn->token?->device->getKey()])
        ->and($otherSignIn->token?->device->fresh())
        ->toBeNull()
        ->and($session->fresh())
        ->toBeNull();
});

it('still asks for the code after a password reset from an application with two-factor', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $signIn = App::make(PasswordService::class)->resetForClient([
        'email' => $user->email,
        'password' => 'a-new-long-password',
        'password_confirmation' => 'a-new-long-password',
        'token' => Password::createToken($user),
    ], applicationClient(), null, signInRequest());

    expect($signIn->result)
        ->toBe(SignInResult::TwoFactorRequired)
        ->and(DeviceSession::query()->count())
        ->toBe(0);
});

it('signs an application in when it accepts an invitation', function (): void {
    Route::get('/invitation/{user}', fn (): string => 'accept')->name('invitation.accept');

    $user = App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    $signIn = App::make(InvitationService::class)->acceptForClient($user, 'a-long-password', applicationClient(), null, invitationRequest($user));

    expect($signIn->isSignedIn())
        ->toBeTrue()
        ->and($user->fresh()->hasUnacceptedInvitation())
        ->toBeFalse();
});

it('makes an application prove its key at every sign-in step over HTTP', function (): void {
    Route::post('/api/sign-in', function (Request $request): array {
        $signIn = App::make(SignInService::class)
            ->forClient(Client::fromRequest($request))
            ->attemptPassword($request->string('email')->toString(), $request->string('password')->toString(), null, $request);

        return $signIn->toArray();
    });

    Route::post('/api/two-factor', function (Request $request): array {
        return App::make(SignInService::class)
            ->forClient(Client::fromRequest($request))
            ->completeTwoFactorChallenge($request->string('challenge')->toString(), $request->string('code')->toString(), $request)
            ->toArray();
    });

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $url = 'https://example.test/api/sign-in';

    $this->postJson($url, ['client_name' => 'Notes', 'email' => $user->email, 'password' => 'password'])
        ->assertStatus(400)
        ->assertJson(['code' => 'invalid_dpop_proof']);

    $stale = $this->postJson($url, ['client_name' => 'Notes', 'email' => $user->email, 'password' => 'password'], [
        'DPoP' => $this->key->proof('POST', $url, nonce: 'stale'),
    ])
        ->assertStatus(400)
        ->assertJson(['code' => 'use_dpop_nonce'])
        ->assertHeader('DPoP-Nonce');

    $challenge = $this->postJson($url, ['client_name' => 'Notes', 'email' => $user->email, 'password' => 'password'], [
        'DPoP' => $this->key->proof('POST', $url, nonce: $stale->headers->get('DPoP-Nonce')),
    ])
        ->assertOk()
        ->assertJson(['result' => 'two_factor_required'])
        ->json('challenge');

    $url = 'https://example.test/api/two-factor';

    $this->postJson($url, ['client_name' => 'Notes', 'challenge' => $challenge, 'code' => currentOtp()], [
        'DPoP' => (new DpopKey)->proof('POST', $url),
    ])
        ->assertStatus(400)
        ->assertJson(['code' => 'invalid_dpop_proof']);

    $signedIn = $this->postJson($url, ['client_name' => 'Notes', 'challenge' => $challenge, 'code' => currentOtp()], [
        'DPoP' => $this->key->proof('POST', $url),
    ])
        ->assertOk()
        ->assertJson(['result' => 'signed_in', 'token_type' => 'DPoP']);

    expect(DeviceSession::query()->sole()->dpop_jkt)
        ->toBe($this->key->thumbprint())
        ->and($signedIn->json('token'))
        ->toStartWith('hzt_');
});

it('never shows the sign-in result\'s secrets when dumped', function (): void {
    $user = User::factory()->create();

    $signIn = applicationSignIn()->attemptPassword($user->email, 'password', null, signInRequest());

    expect(print_r($signIn, true))
        ->not->toContain((string) $signIn->token?->token)
        ->not->toContain((string) $signIn->deviceKey)
        ->and($signIn)
        ->toBeInstanceOf(ClientSignIn::class);
});

it('ends a waiting invitation on an application sign-in and logs it, as for a browser sign-in', function (): void {
    Config::set('haztakki-auth.features.security_log', true);

    $user = User::factory()->create(['invited_at' => Date::now()]);

    applicationSignIn()->sendEmailCode($user->email);

    applicationSignIn()->attemptEmailCode($user->email, $this->emailedCode($user), null, signInRequest());

    expect($user->fresh()->hasUnacceptedInvitation())->toBeFalse();

    $this->assertSecurityLogged($user, 'signed_in');
});

it('lets the server choose what an application\'s token may do', function (): void {
    $user = User::factory()->create();

    $signIn = App::make(SignInService::class)
        ->forClient(applicationClient(), ['drive:read'])
        ->attemptPassword($user->email, 'password', null, signInRequest());

    expect($signIn->token?->device->abilities)->toBe(['drive:read']);
});

it('binds nothing from a proof sent at sign-in with DPoP off', function (): void {
    Config::set('haztakki-auth.tokens.dpop', 'off');

    $request = signInRequest();

    $request->headers->set('DPoP', $this->key->proof('POST', 'https://example.test/api/sign-in'));

    expect(Client::fromRequest($request)->dpopJkt)->toBeNull();
});
