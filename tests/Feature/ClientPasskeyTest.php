<?php

declare(strict_types=1);

use Haztakki\Auth\AuthServiceProvider;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Notifications\PasskeyChanged;
use Haztakki\Auth\Services\ClientSignInService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\PasskeyService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\AndroidOrigin;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\ClientSignIn;
use Haztakki\Auth\Support\PasskeyCredential;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Testing\FakePasskey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Validator;
use Illuminate\Testing\TestResponse;
use Illuminate\Validation\ValidationException;

function androidFingerprint(): string
{
    return 'FA:C6:17:45:DC:09:03:78:6F:B9:ED:E6:2A:96:2B:39:9F:73:48:F0:BB:6F:89:9B:83:32:66:75:91:03:3B:9C';
}

beforeEach(function (): void {
    Notification::fake();

    Config::set('passkeys.relying_party_id', 'example.test');

    Config::set('passkeys.allowed_origins', ['https://example.test']);

    $this->key = new DpopKey;

    Route::middleware('auth:token')->group(function (): void {
        Route::post('/api/passkeys/options', fn (Request $request, PasskeyService $passkeyService): array => $passkeyService->registrationOptions($request->user())->toArray());

        Route::post('/api/passkeys', function (Request $request, PasskeyService $passkeyService): array {
            $request->validate([...PasskeyCredential::registrationRules(), 'challenge' => ['required', 'string'], 'name' => ['required', 'string', 'max:255']]);

            $passkey = $passkeyService->register($request->user(), $request->string('challenge')->toString(), $request->string('name')->toString(), $request->array('credential'));

            return ['passkey' => $passkey->identifier()];
        });

        Route::post('/api/identity-confirmation/passkey/options', fn (Request $request, IdentityConfirmationService $identityConfirmationService): array => $identityConfirmationService->passkeyOptions($request->user())->toArray());

        Route::post('/api/identity-confirmation/passkey', function (Request $request, IdentityConfirmationService $identityConfirmationService): array {
            $request->validate([...PasskeyCredential::assertionRules(), 'challenge' => ['required', 'string']]);

            $identityConfirmationService->confirmPasskey($request->user(), $request->string('challenge')->toString(), $request->array('credential'));

            return ['confirmed' => $identityConfirmationService->isConfirmedWithSecondFactor($request->user())];
        });

        Route::get('/api/identity-confirmation', fn (Request $request, IdentityConfirmationService $identityConfirmationService): array => ['confirmed' => $identityConfirmationService->isConfirmedWithSecondFactor($request->user())]);
    });
});

function passkeyClient(?DpopKey $key = null): Client
{
    return new Client('Notes for Android', 'android', '1.0', 'Pixel 9', dpopJkt: ($key ?? test()->key)->thumbprint());
}

function passkeySignIn(?Client $client = null, ?array $abilities = null): ClientSignInService
{
    return App::make(SignInService::class)->forClient($client ?? passkeyClient(), $abilities);
}

function addPasskey(User $user, FakePasskey $passkey): TestResponse
{
    test()->actingAsDevice($user);

    $options = test()
        ->postJson('https://example.test/api/passkeys/options')
        ->assertOk()
        ->json();

    return test()->postJson('https://example.test/api/passkeys', [
        'challenge' => $options['challenge'],
        'name' => 'Pixel 9',
        'credential' => $passkey->register($options['options']),
    ]);
}

function registeredPasskey(User $user, ?FakePasskey $passkey = null): FakePasskey
{
    $passkey ??= new FakePasskey;

    addPasskey($user, $passkey)->assertOk();

    return $passkey;
}

it('gives an account without an email address or password a passkey to sign in and confirm with', function (): void {
    $user = User::factory()->withoutEmail()->create(['name' => 'Emma', 'password' => null]);

    expect(App::make(PasskeyService::class)->registrationOptions($user)->toArray()['options']['user'])
        ->toMatchArray(['name' => 'Emma', 'displayName' => 'Emma']);

    $passkey = registeredPasskey($user);

    $options = $this->postJson('https://example.test/api/identity-confirmation/passkey/options')->assertOk()->json();

    $this->postJson('https://example.test/api/identity-confirmation/passkey', ['challenge' => $options['challenge'], 'credential' => $passkey->use($options['options'])])
        ->assertOk()
        ->assertExactJson(['confirmed' => true]);

    $options = passkeySignIn()->passkeyOptions();

    $signIn = passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey'));

    expect($signIn->result)
        ->toBe(SignInResult::SignedIn)
        ->and($signIn->token?->device->isFor($user))
        ->toBeTrue();
});

it('signs an application in with a passkey for a token, without a session', function (): void {
    $user = User::factory()->create();

    $passkey = registeredPasskey($user);

    $options = passkeySignIn()->passkeyOptions();

    expect($options->toArray())
        ->toHaveKeys(['challenge', 'options'])
        ->and($options->options['rpId'])
        ->toBe('example.test')
        ->and($options->options['allowCredentials'] ?? [])
        ->toBe([]);

    $signIn = passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey'));

    expect($signIn->result)
        ->toBe(SignInResult::SignedIn)
        ->and($signIn->toArray())
        ->toHaveKeys(['token', 'device_key'])
        ->and($signIn->token?->device->user_id)
        ->toBe($user->getKey())
        ->and(Auth::guard('web')->check())
        ->toBeFalse();

    $this->assertSecurityLogged($user, 'signed_in');
});

it('accepts a passkey alone with two-factor on, and cancels a pending two-factor reset', function (): void {
    Config::set('haztakki-auth.features.two_factor_reset', true);

    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create(['two_factor_reset_requested_at' => Date::now()]);

    $passkey = registeredPasskey($user);

    $options = passkeySignIn()->passkeyOptions();

    $signIn = passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey'));

    expect($signIn->isSignedIn())
        ->toBeTrue()
        ->and($user->refresh()->two_factor_reset_requested_at)
        ->toBeNull();
});

it('keeps the abilities chosen when a passkey sign-in started', function (): void {
    $user = User::factory()->create();

    $passkey = registeredPasskey($user);

    $options = passkeySignIn(abilities: ['notes:read'])->passkeyOptions();

    $signIn = passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey'));

    expect($signIn->token?->device->abilities)->toBe(['notes:read']);
});

it('gives a passkey sign-in the remember choice', function (): void {
    Config::set('haztakki-auth.remember.choices_in_minutes', ['week' => 60 * 24 * 7]);

    Config::set('haztakki-auth.remember.default', 'week');

    $user = User::factory()->create();

    $passkey = registeredPasskey($user);

    $options = passkeySignIn()->passkeyOptions();

    $signIn = passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), true, signInRequest('/api/sign-in/passkey'));

    $inAWeek = Date::now()
        ->addWeek()
        ->toDateString();

    expect($signIn->token?->device->expires_at?->toDateString())->toBe($inAWeek);
});

it('uses a passkey challenge once, even when the passkey is refused', function (): void {
    $user = User::factory()->create();

    $passkey = registeredPasskey($user);

    $options = passkeySignIn()->passkeyOptions();

    expect(fn (): ClientSignIn => passkeySignIn()->attemptPasskey($options->challenge, (new FakePasskey)->use($options), null, signInRequest('/api/sign-in/passkey')))
        ->toThrow(ValidationException::class, 'Passkey not recognized. It may have been removed from your account.');

    expect(fn (): ClientSignIn => passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey')))
        ->toThrow(ValidationException::class, 'Passkey verification session expired. Please try again.');
});

it('refuses a passkey response for another challenge', function (): void {
    $user = User::factory()->create();

    $passkey = registeredPasskey($user);

    $options = passkeySignIn()->passkeyOptions();

    $otherOptions = passkeySignIn()->passkeyOptions();

    expect(fn (): ClientSignIn => passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($otherOptions), null, signInRequest('/api/sign-in/passkey')))
        ->toThrow(ValidationException::class, 'Unable to verify passkey. Please try again.');
});

it('refuses a malformed passkey response', function (): void {
    $options = passkeySignIn()->passkeyOptions();

    passkeySignIn()->attemptPasskey($options->challenge, ['id' => 'x', 'rawId' => 'x', 'type' => 'public-key', 'response' => []], null, signInRequest('/api/sign-in/passkey'));
})
    ->throws(ValidationException::class, 'Invalid credential format.');

it('lets only the application holding the key that started a passkey sign-in finish it', function (): void {
    $user = User::factory()->create();

    $passkey = registeredPasskey($user);

    $options = passkeySignIn()->passkeyOptions();

    expect(fn (): ClientSignIn => passkeySignIn(passkeyClient(new DpopKey))->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey')))
        ->toThrow(DpopException::class);

    $signIn = passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey'));

    expect($signIn->isSignedIn())->toBeTrue();
});

it('treats a passkey challenge as no two-factor challenge, and leaves it alone when asked whose it is', function (): void {
    $user = User::factory()->create();

    $passkey = registeredPasskey($user);

    $options = passkeySignIn()->passkeyOptions();

    expect(passkeySignIn()->challengedUser($options->challenge))->toBeNull();

    expect(fn (): ClientSignIn => passkeySignIn()->completeTwoFactorChallenge($options->challenge, '123456', signInRequest('/api/sign-in/passkey')))
        ->toThrow(ValidationException::class, 'This sign-in has expired. Please sign in again.');

    $signIn = passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey'));

    expect($signIn->isSignedIn())->toBeTrue();
});

it('refuses an application\'s passkey sign-in while passkeys are switched off', function (): void {
    Config::set('haztakki-auth.features.passkeys', false);

    passkeySignIn()->passkeyOptions();
})
    ->throws(FeatureDisabledException::class);

it('adds a passkey for an application and emails the person', function (): void {
    $user = User::factory()->create();

    registeredPasskey($user);

    $names = Passkey::query()
        ->whereBelongsTo($user)
        ->pluck('name')
        ->all();

    expect($names)->toBe(['Pixel 9']);

    Notification::assertSentTo($user, PasskeyChanged::class);

    $this->assertSecurityLogged($user, 'passkey_added');
});

it('accepts a registration challenge only from the device that asked for it', function (): void {
    $user = User::factory()->create();

    $passkey = new FakePasskey;

    $this->actingAsDevice($user);

    $options = $this->postJson('https://example.test/api/passkeys/options')->json();

    $this->actingAsDevice($user);

    $this->postJson('https://example.test/api/passkeys', [
        'challenge' => $options['challenge'],
        'name' => 'Pixel 9',
        'credential' => $passkey->register($options['options']),
    ])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['credential' => 'Passkey registration session expired. Please try again.']);

    expect(Passkey::query()->count())->toBe(0);
});

it('accepts a registration challenge only for the person it was given to', function (): void {
    $user = User::factory()->create();

    $otherUser = User::factory()->create();

    $this->actingAsDevice($user);

    $options = $this->postJson('https://example.test/api/passkeys/options')->json();

    expect(fn (): Passkey => App::make(PasskeyService::class)->register($otherUser, $options['challenge'], 'Pixel 9', (new FakePasskey)->register($options['options'])))
        ->toThrow(ValidationException::class, 'Passkey registration session expired. Please try again.');

    $this->postJson('https://example.test/api/passkeys', [
        'challenge' => $options['challenge'],
        'name' => 'Pixel 9',
        'credential' => (new FakePasskey)->register($options['options']),
    ])
        ->assertOk();
});

it('refuses a passkey from an origin that isn\'t allowed', function (): void {
    addPasskey(User::factory()->create(), new FakePasskey('https://elsewhere.test'))
        ->assertJsonValidationErrors(['credential' => 'Unable to register passkey. Please try again.']);
});

it('accepts an Android application\'s passkeys once its signing certificate is listed', function (): void {
    $user = User::factory()->create();

    $android = new FakePasskey(AndroidOrigin::fromFingerprint(androidFingerprint()));

    addPasskey($user, $android)->assertJsonValidationErrors('credential');

    Config::set('haztakki-auth.passkeys.android_certificate_fingerprints', androidFingerprint().',');

    (new AuthServiceProvider(App::getFacadeRoot()))->boot();

    expect(Config::get('passkeys.allowed_origins'))->toBe(['https://example.test', AndroidOrigin::fromFingerprint(androidFingerprint())]);

    $passkey = registeredPasskey($user, $android);

    $options = passkeySignIn()->passkeyOptions();

    $signIn = passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey'));

    expect($signIn->isSignedIn())->toBeTrue();
});

it('logs and skips a mistyped Android fingerprint, leaving the others and the application running', function (): void {
    Log::spy();

    Config::set('haztakki-auth.passkeys.android_certificate_fingerprints', 'AB:CD,'.androidFingerprint());

    (new AuthServiceProvider(App::getFacadeRoot()))->boot();

    expect(Config::get('passkeys.allowed_origins'))->toBe(['https://example.test', AndroidOrigin::fromFingerprint(androidFingerprint())]);

    Log::shouldHaveReceived('warning')
        ->once()
        ->withArgs(fn (string $message): bool => str_contains($message, '"AB:CD" is not a SHA-256 certificate fingerprint'));
});

it('builds an Android origin from the base64url SHA-256 of the signing certificate', function (): void {
    expect(AndroidOrigin::fromFingerprint(androidFingerprint()))
        ->toBe('android:apk-key-hash:-sYXRdwJA3hvue3mKpYrOZ9zSPC7b4mbgzJmdZEDO5w')
        ->and(AndroidOrigin::fromFingerprint(strtolower(str_replace(':', '', androidFingerprint()))))
        ->toBe(AndroidOrigin::fromFingerprint(androidFingerprint()))
        ->and(AndroidOrigin::fromFingerprints([androidFingerprint(), ' ', androidFingerprint()]))
        ->toBe([AndroidOrigin::fromFingerprint(androidFingerprint())]);
});

it('refuses a signing certificate fingerprint that isn\'t SHA-256', function (): void {
    AndroidOrigin::fromFingerprint('AB:CD');
})
    ->throws(InvalidArgumentException::class);

it('lets an application remove its own passkey, never someone else\'s', function (): void {
    $user = User::factory()->create();

    $otherUser = User::factory()->create();

    registeredPasskey($user);

    $passkey = Passkey::query()
        ->whereBelongsTo($user)
        ->sole();

    expect(function () use ($otherUser, $passkey): void {
        App::make(PasskeyService::class)->delete($otherUser, $passkey);
    })->toThrow(ValidationException::class);

    App::make(PasskeyService::class)->delete($user, $passkey);

    expect(Passkey::query()->count())->toBe(0);
});

it('refuses to remove an application\'s passkey while passkeys are switched off', function (): void {
    $user = User::factory()->create();

    registeredPasskey($user);

    $passkey = Passkey::query()
        ->whereBelongsTo($user)
        ->sole();

    Config::set('haztakki-auth.features.passkeys', false);

    expect(function () use ($user, $passkey): void {
        App::make(PasskeyService::class)->delete($user, $passkey);
    })->toThrow(FeatureDisabledException::class);

    expect(Passkey::query()->count())->toBe(1);
});

it('lets an application confirm it\'s them with a passkey, which counts for that application only', function (): void {
    $user = User::factory()->create();

    $passkey = registeredPasskey($user);

    $this->actingAsDevice($user);

    $options = $this->postJson('https://example.test/api/identity-confirmation/passkey/options')->json();

    expect($options['options']['allowCredentials'][0]['id'])->toBe($passkey->id());

    $this->postJson('https://example.test/api/identity-confirmation/passkey', [
        'challenge' => $options['challenge'],
        'credential' => $passkey->use($options['options']),
    ])
        ->assertOk()
        ->assertJson(['confirmed' => true]);

    $this->getJson('https://example.test/api/identity-confirmation')->assertJson(['confirmed' => true]);

    $this->actingAsDevice($user);

    $this->getJson('https://example.test/api/identity-confirmation')->assertJson(['confirmed' => false]);
});

it('never lets someone else\'s passkey confirm it\'s them', function (): void {
    $user = User::factory()->create();

    $otherUser = User::factory()->create();

    registeredPasskey($user);

    $othersPasskey = registeredPasskey($otherUser);

    $this->actingAsDevice($user);

    $options = $this->postJson('https://example.test/api/identity-confirmation/passkey/options')->json();

    $this->postJson('https://example.test/api/identity-confirmation/passkey', [
        'challenge' => $options['challenge'],
        'credential' => $othersPasskey->use($options['options']),
    ])
        ->assertJsonValidationErrors(['credential' => 'Passkey not recognized. It may have been removed from your account.']);
});

it('signs an application in with a passkey for a token, skipping new-device verification', function (): void {
    Config::set('haztakki-auth.features.new_device_verification', true);

    $user = User::factory()->create();

    $passkey = registeredPasskey($user);

    $options = passkeySignIn()->passkeyOptions();

    $signIn = passkeySignIn()->attemptPasskey($options->challenge, $passkey->use($options), null, signInRequest('/api/sign-in/passkey'));

    expect($signIn->result)
        ->toBe(SignInResult::SignedIn)
        ->and($signIn->token?->device->user_id)
        ->toBe($user->getKey());
});

it('accepts the credentials a passkey makes and uses under their own rules', function (): void {
    $passkey = new FakePasskey;

    $registration = $passkey->register(passkeySignIn()->passkeyOptions()->options);

    $assertion = $passkey->use(passkeySignIn()->passkeyOptions()->options);

    $registrationAsAssertion = Validator::make(['credential' => $registration], PasskeyCredential::assertionRules())
        ->errors()
        ->keys();

    $assertionAsRegistration = Validator::make(['credential' => $assertion], PasskeyCredential::registrationRules())
        ->errors()
        ->keys();

    expect(Validator::make(['credential' => $registration], PasskeyCredential::registrationRules())->passes())
        ->toBeTrue()
        ->and(Validator::make(['credential' => $assertion], PasskeyCredential::assertionRules())->passes())
        ->toBeTrue()
        ->and($registrationAsAssertion)
        ->toBe(['credential.response.authenticatorData', 'credential.response.signature'])
        ->and($assertionAsRegistration)
        ->toBe(['credential.response.attestationObject']);
});

it('refuses a credential whose fields are the wrong type', function (array $change, string $field): void {
    $credential = array_replace_recursive((new FakePasskey)->use(passkeySignIn()->passkeyOptions()->options), $change);

    $errors = Validator::make(['credential' => $credential], PasskeyCredential::assertionRules())
        ->errors()
        ->keys();

    expect($errors)->toBe([$field]);
})
    ->with([
        'a response that is a list' => [['response' => ['clientDataJSON' => ['a', 'b']]], 'credential.response.clientDataJSON'],
        'another type' => [['type' => 'password'], 'credential.type'],
        'an unknown attachment' => [['authenticatorAttachment' => 'usb'], 'credential.authenticatorAttachment'],
        'a numeric user handle' => [['response' => ['userHandle' => 42]], 'credential.response.userHandle'],
    ]);

it('lets a credential leave out its user handle and attachment', function (): void {
    $credential = (new FakePasskey)->use(passkeySignIn()->passkeyOptions()->options);

    $credential['response']['userHandle'] = null;

    $credential['authenticatorAttachment'] = null;

    expect(Validator::make(['credential' => $credential], PasskeyCredential::assertionRules())->passes())
        ->toBeTrue();
});

it('lists the transports a new passkey reports as strings', function (): void {
    $credential = (new FakePasskey)->register(passkeySignIn()->passkeyOptions()->options);

    $credential['response']['transports'] = ['internal', 7];

    $errors = Validator::make(['credential' => $credential], PasskeyCredential::registrationRules())
        ->errors()
        ->keys();

    expect($errors)->toBe(['credential.response.transports.1']);
});
