<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\DeviceSessionEnded;
use Haztakki\Auth\Events\DeviceTokenIssued;
use Haztakki\Auth\Events\DeviceTokenRevoked;
use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Exceptions\TokenKeyException;
use Haztakki\Auth\Http\Middleware\RequireAbility;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Services\AccountDeletionService;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\DeviceTokenService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\Dpop;
use Haztakki\Auth\Support\NewDeviceToken;
use Haztakki\Auth\Support\TokenKeys;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;

beforeEach(function (): void {
    Route::middleware('auth:token')->group(function (): void {
        Route::get('/api/me', fn (Request $request): array => [
            'id' => $request->user()?->getKey(),
            'device' => CurrentDevice::token()?->identifier(),
        ]);

        Route::post('/api/password', function (Request $request): array {
            App::make(PasswordService::class)->change($request->user(), 'a-new-long-password');

            return ['changed' => true];
        });

        Route::post('/api/sign-out', function (): array {
            App::make(SignInService::class)->signOut();

            return ['signed_out' => true];
        });

        Route::get('/api/sync', fn (): array => ['ok' => true])->middleware(RequireAbility::using('sync'));
    });
});

it('signs the application in with a bound token on every request', function (): void {
    Event::fake([DeviceTokenIssued::class]);

    $user = User::factory()->create();

    $key = new DpopKey;

    $issued = issueToken($user, $key);

    expect($issued->token)
        ->toStartWith('hzt_')
        ->toHaveLength(53)
        ->and($issued->type())
        ->toBe('DPoP')
        ->and($issued->device->isToken())
        ->toBeTrue()
        ->and($issued->device->dpop_jkt)
        ->toBe($key->thumbprint());

    callWithToken('GET', '/api/me', $issued->token, $key)
        ->assertOk()
        ->assertJson(['id' => $user->getKey(), 'device' => $issued->device->identifier()])
        ->assertHeader('DPoP-Nonce');

    Event::assertDispatched(DeviceTokenIssued::class, fn (DeviceTokenIssued $event): bool => $event->device->is($issued->device));
});

it('stores only an HMAC of the token, under the token key, never the APP_KEY', function (): void {
    $issued = issueToken(User::factory()->create(), new DpopKey);

    $row = DeviceSession::query()->sole();

    expect($row->token_hash)
        ->not->toBe($issued->token)
        ->and($row->token_hash)
        ->not->toBe(hash('sha256', $issued->token))
        ->and($row->token_hash)
        ->toBe(hash_hmac('sha256', $issued->token, hash_hkdf('sha256', str_repeat("\x07", 32), 32, 'haztakki-auth/tokens/v1')))
        ->and($row->token_key_id)
        ->toBe(TokenKeys::id())
        ->and($row->session_id)
        ->toBeNull()
        ->and($row->toArray())
        ->not->toHaveKeys(['token_hash', 'token_key_id', 'dpop_jkt', 'session_id']);
});

it('refuses a bound token without its own key\'s proof', function (Closure $call): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $call($issued->token, $key)
        ->assertUnauthorized()
        ->assertJsonMissing(['id' => 1]);
})
    ->with([
        'as a bearer token' => fn (string $token): TestResponse => callWithToken('GET', '/api/me', $token, null),
        'with another key\'s proof' => fn (string $token): TestResponse => callWithToken('GET', '/api/me', $token, new DpopKey),
        'with the DPoP scheme but no proof' => fn (string $token): TestResponse => callWithToken('GET', '/api/me', $token, null, scheme: 'DPoP'),
        'with a proof for another method' => fn (string $token, DpopKey $key): TestResponse => callWithToken('GET', '/api/me', $token, $key, ['htm' => 'POST']),
        'with a proof for another URL' => fn (string $token, DpopKey $key): TestResponse => callWithToken('GET', '/api/me', $token, $key, ['htu' => 'https://example.test/api/other']),
        'with a proof for another token' => fn (string $token, DpopKey $key): TestResponse => callWithToken('GET', '/api/me', $token, $key, ['ath' => 'nope']),
        'with a proof that is too old' => fn (string $token, DpopKey $key): TestResponse => callWithToken('GET', '/api/me', $token, $key, ['iat' => Date::now()
            ->subMinutes(10)
            ->getTimestamp()]),
        'with a proof from the future' => fn (string $token, DpopKey $key): TestResponse => callWithToken('GET', '/api/me', $token, $key, ['iat' => Date::now()
            ->addMinutes(5)
            ->getTimestamp()]),
    ]);

it('accepts a proof only once', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $url = 'https://example.test/api/me';

    $proof = $key->proof('GET', $url, accessToken: $issued->token);

    $server = ['HTTP_AUTHORIZATION' => 'DPoP '.$issued->token, 'HTTP_DPOP' => $proof, 'HTTP_ACCEPT' => 'application/json'];

    $this->call('GET', $url, server: $server)->assertOk();

    $this->call('GET', $url, server: $server)
        ->assertUnauthorized()
        ->assertJson(['code' => 'invalid_dpop_proof']);
});

it('answers a proof without the current nonce with one to retry with', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $response = callWithToken('GET', '/api/me', $issued->token, $key, ['nonce' => 'stale'])
        ->assertUnauthorized()
        ->assertJson(['code' => 'use_dpop_nonce'])
        ->assertHeader('DPoP-Nonce');

    expect($response->headers->get('WWW-Authenticate'))->toContain('error="use_dpop_nonce"');

    $url = 'https://example.test/api/me';

    $this->call('GET', $url, server: [
        'HTTP_AUTHORIZATION' => 'DPoP '.$issued->token,
        'HTTP_DPOP' => $key->proof('GET', $url, nonce: $response->headers->get('DPoP-Nonce'), accessToken: $issued->token),
        'HTTP_ACCEPT' => 'application/json',
    ])->assertOk();
});

it('still accepts the last nonce after it rotates, but not the one before', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $this->freezeSecond();

    $nonce = Dpop::nonce();

    $this->travel(5)->minutes();

    callWithToken('GET', '/api/me', $issued->token, $key, ['nonce' => $nonce])->assertOk();

    $this->travel(5)->minutes();

    callWithToken('GET', '/api/me', $issued->token, $key, ['nonce' => $nonce])->assertJson(['code' => 'use_dpop_nonce']);
});

it('gives the same answer to a token that does not exist, is malformed, or is mangled', function (string $token): void {
    $response = callWithToken('GET', '/api/me', $token, null);

    $response->assertUnauthorized()->assertExactJson(['message' => 'Unauthenticated.', 'code' => 'invalid_token']);
})
    ->with([
        'made up' => 'hzt_'.str_repeat('a', 49),
        'not ours' => 'eyJhbGciOiJIUzI1NiJ9.e30.ZRrHA1JJJW8opsbCGfG_HACGpVUMN_a9IV7pAx_Zmeo',
        'empty-ish' => 'x',
    ]);

it('gives a request with no token at all the DPoP challenge', function (): void {
    $response = $this->getJson('https://example.test/api/me')
        ->assertUnauthorized()
        ->assertJson(['code' => 'unauthenticated']);

    expect($response->headers->get('WWW-Authenticate'))->toBe('DPoP algs="ES256"');
});

it('refuses a token over plain HTTP', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $url = 'http://example.test/api/me';

    $this->call('GET', $url, server: [
        'HTTP_AUTHORIZATION' => 'DPoP '.$issued->token,
        'HTTP_DPOP' => $key->proof('GET', $url, accessToken: $issued->token),
        'HTTP_ACCEPT' => 'application/json',
    ])
        ->assertUnauthorized()
        ->assertJson(['code' => 'https_required']);
});

it('throttles bad tokens per address, and still lets a good token through', function (): void {
    Config::set('haztakki-auth.throttle.limiters.tokens.max_attempts', 3);

    foreach (range(1, 3) as $attempt) {
        callWithToken('GET', '/api/me', 'hzt_'.str_repeat('b', 49), null)->assertUnauthorized();
    }

    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    callWithToken('GET', '/api/me', 'hzt_'.str_repeat('b', 49), null)
        ->assertTooManyRequests()
        ->assertHeader('Retry-After');

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();
});

it('accepts an unbound token as a bearer token only while DPoP is optional', function (): void {
    Config::set('haztakki-auth.tokens.dpop', 'optional');

    $user = User::factory()->create();

    $issued = issueToken($user);

    expect($issued->type())->toBe('Bearer');

    callWithToken('GET', '/api/me', $issued->token, null)
        ->assertOk()
        ->assertJson(['id' => $user->getKey()]);

    callWithToken('GET', '/api/me', $issued->token, new DpopKey)->assertUnauthorized();

    Config::set('haztakki-auth.tokens.dpop', 'required');

    callWithToken('GET', '/api/me', $issued->token, null)->assertUnauthorized();
});

it('still needs a bound token\'s proof when DPoP is switched off', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    Config::set('haztakki-auth.tokens.dpop', 'off');

    callWithToken('GET', '/api/me', $issued->token, null)->assertUnauthorized();

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();
});

it('issues no token without a key while DPoP is required', function (): void {
    issueToken(User::factory()->create());
})
    ->throws(DpopException::class);

it('stops and removes a token unused for the idle expiry', function (): void {
    Event::fake([DeviceSessionEnded::class, DeviceTokenRevoked::class]);

    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $this->travel(89)->days();

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();

    $this->travel(91)->days();

    callWithToken('GET', '/api/me', $issued->token, $key)
        ->assertUnauthorized()
        ->assertJson(['code' => 'invalid_token']);

    expect(DeviceSession::query()->count())->toBe(0);

    Event::assertDispatched(DeviceSessionEnded::class, fn (DeviceSessionEnded $event): bool => $event->reason === DeviceSessionEndReason::Expired);

    Event::assertNotDispatched(DeviceTokenRevoked::class);
});

it('touches a token\'s last activity at most once per refresh interval', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $first = $issued->device->last_activity;

    $this->travel(30)->seconds();

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();

    expect($issued->device->fresh()->last_activity)->toBe($first);

    $this->travel(31)->seconds();

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();

    expect($issued->device->fresh()->last_activity)->toBeGreaterThan($first);
});

it('stops a token working past its own end', function (): void {
    $key = new DpopKey;

    $user = User::factory()->create();

    $issued = App::make(DeviceTokenService::class)->issue($user, Request::create('https://example.test'), new Client('App', dpopJkt: $key->thumbprint()), expiresAt: Date::now()->addDay());

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();

    $this->travel(25)->hours();

    callWithToken('GET', '/api/me', $issued->token, $key)->assertUnauthorized();
});

it('caps every token at the maximum lifetime', function (): void {
    Config::set('haztakki-auth.tokens.max_lifetime_in_days', 30);

    $issued = issueToken(User::factory()->create(), new DpopKey);

    expect($issued->device->expires_at?->toDateString())->toBe(
        Date::now()
            ->addDays(30)
            ->toDateString(),
    );
});

it('prunes idle tokens by their own expiry and sessions by theirs', function (): void {
    $user = User::factory()->create();

    issueToken($user, new DpopKey);

    $session = DeviceSession::factory()
        ->for($user)
        ->create();

    $this->travel(3)->hours();

    expect(App::make(DeviceSessionService::class)->prune())
        ->toBe(1)
        ->and(
            DeviceSession::query()
                ->whereKey($session->getKey())
                ->exists(),
        )
        ->toBeFalse()
        ->and(
            DeviceSession::query()
                ->whereNotNull('token_hash')
                ->count(),
        )
        ->toBe(1);

    $this->travel(91)->days();

    expect(App::make(DeviceSessionService::class)->prune())->toBe(1);
});

it('shows tokens with the sessions in the devices list', function (): void {
    $user = User::factory()->create();

    issueToken($user, new DpopKey);

    DeviceSession::factory()
        ->for($user)
        ->create();

    expect(App::make(DeviceSessionService::class)->active($user))
        ->toHaveCount(2)
        ->and(
            App::make(DeviceSessionService::class)
                ->active($user)
                ->filter->isToken(),
        )
        ->toHaveCount(1);
});

it('limits what a token reaches by its abilities, and gives a session them all', function (): void {
    $user = User::factory()->create();

    $key = new DpopKey;

    $limited = issueToken($user, $key, ['profile']);

    callWithToken('GET', '/api/sync', $limited->token, $key)
        ->assertForbidden()
        ->assertJson(['code' => 'missing_ability', 'ability' => 'sync']);

    $synchronisationToken = issueToken($user, $key, ['sync']);

    callWithToken('GET', '/api/sync', $synchronisationToken->token, $key)->assertOk();

    $everything = issueToken($user, $key);

    callWithToken('GET', '/api/sync', $everything->token, $key)->assertOk();

    Route::middleware(['web', 'auth:web', RequireAbility::using('sync')])->get('/web/sync', fn (): string => 'ok');

    $this->actingAs($user, 'web')
        ->get('https://example.test/web/sync')
        ->assertOk();
});

it('refuses an ability outside the allowed characters', function (): void {
    issueToken(User::factory()->create(), new DpopKey, ['Sync Everything']);
})
    ->throws(InvalidArgumentException::class);

it('ends the application\'s token and nothing else when signing out from the application', function (): void {
    Event::fake([DeviceTokenRevoked::class]);

    $user = User::factory()->create();

    $key = new DpopKey;

    $issued = issueToken($user, $key);

    $otherToken = issueToken($user, $key);

    callWithToken('POST', '/api/sign-out', $issued->token, $key)->assertOk();

    callWithToken('GET', '/api/me', $issued->token, $key)
        ->assertUnauthorized()
        ->assertJson(['code' => 'invalid_token']);

    callWithToken('GET', '/api/me', $otherToken->token, $key)->assertOk();

    Event::assertDispatched(DeviceTokenRevoked::class, fn (DeviceTokenRevoked $event): bool => $event->reason === DeviceSessionEndReason::SignedOut);
});

it('tells a token signed out from another device why', function (): void {
    $user = User::factory()->create();

    $key = new DpopKey;

    $issued = issueToken($user, $key);

    App::make(AccountSecurityService::class)->signOutDevice($user, $issued->device->identifier(), note: 'Lost phone');

    callWithToken('GET', '/api/me', $issued->token, $key)
        ->assertUnauthorized()
        ->assertExactJson([
            'message' => SignOutReason::SignedOut->message(),
            'code' => 'signed_out',
            'reason' => 'signed_out',
            'note' => 'Lost phone',
        ]);
});

it('keeps the application and signs out every other session and token on a password change from that application', function (): void {
    $user = User::factory()->create();

    $key = new DpopKey;

    $current = issueToken($user, $key);

    $otherToken = issueToken($user, $key);

    $session = DeviceSession::factory()
        ->for($user)
        ->create();

    callWithToken('POST', '/api/password', $current->token, $key)->assertOk();

    callWithToken('GET', '/api/me', $current->token, $key)->assertOk();

    callWithToken('GET', '/api/me', $otherToken->token, $key)
        ->assertUnauthorized()
        ->assertJson(['reason' => 'password_changed']);

    expect(
        DeviceSession::query()
            ->pluck('id')
            ->all(),
    )
        ->toBe([$current->device->getKey()])
        ->and($session->fresh())
        ->toBeNull();
});

it('signs out every token on a password change in the browser', function (): void {
    $user = User::factory()->create();

    $key = new DpopKey;

    $issued = issueToken($user, $key);

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    App::make(AccountSecurityService::class)->passwordChanged($user, $current, SignOutReason::PasswordChanged);

    callWithToken('GET', '/api/me', $issued->token, $key)
        ->assertUnauthorized()
        ->assertJson(['reason' => 'password_changed']);

    expect($current->fresh())->not->toBeNull();
});

it('ends every token when signing out other devices, everywhere, or securing the account', function (Closure $action): void {
    $user = User::factory()->create();

    $key = new DpopKey;

    $issued = issueToken($user, $key);

    $session = DeviceSession::factory()
        ->for($user)
        ->create();

    $action($user, $session);

    callWithToken('GET', '/api/me', $issued->token, $key)
        ->assertUnauthorized()
        ->assertJson(['code' => 'signed_out']);
})
    ->with([
        'other devices' => function (User $user, DeviceSession $session): void {
            App::make(AccountSecurityService::class)->signOutOtherDevices($user, $session, SignOutReason::SignedOut);
        },
        'everywhere' => function (User $user): void {
            App::make(AccountSecurityService::class)->signOutEverywhere($user);
        },
        'secure account' => fn (User $user): array => App::make(AccountSecurityService::class)->secureAccount($user),
    ]);

it('ends the account\'s tokens when deleting it', function (): void {
    Config::set('haztakki-auth.account_deletion.grace_period_in_days', 0);

    $user = User::factory()->create();

    $key = new DpopKey;

    $issued = issueToken($user, $key);

    App::make(AccountDeletionService::class)->schedule($user);

    $this->travel(1)->minute();

    App::make(AccountDeletionService::class)->deleteDue();

    expect(DeviceSession::query()->count())->toBe(0);

    callWithToken('GET', '/api/me', $issued->token, $key)->assertUnauthorized();
});

it('leaves browser sessions alone when revoking all tokens', function (): void {
    $user = User::factory()->create();

    issueToken($user, new DpopKey);

    issueToken(User::factory()->create(), new DpopKey);

    $session = DeviceSession::factory()
        ->for($user)
        ->create();

    expect(App::make(DeviceTokenService::class)->revokeAll($user))
        ->toBe(1)
        ->and(App::make(DeviceTokenService::class)->revokeAll())
        ->toBe(1)
        ->and($session->fresh())
        ->not->toBeNull();
});

it('accepts a token stored under a previous key and stores it again under the current one', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $old = Config::get('haztakki-auth.tokens.key');

    $oldId = TokenKeys::id();

    Config::set('haztakki-auth.tokens.key', TokenKeys::generate());

    Config::set('haztakki-auth.tokens.previous_keys', $old);

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();

    expect($issued->device->fresh()->token_key_id)
        ->toBe(TokenKeys::id())
        ->not->toBe($oldId)
        ->and(App::make(DeviceTokenService::class)->keyStatus())
        ->toMatchArray(['current_count' => 1, 'other_count' => 0]);

    Config::set('haztakki-auth.tokens.previous_keys', null);

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();
});

it('refuses a token stored under a removed key', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    Config::set('haztakki-auth.tokens.key', TokenKeys::generate());

    callWithToken('GET', '/api/me', $issued->token, $key)->assertUnauthorized();
});

it('keeps tokens working when the APP_KEY changes', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    Config::set('app.key', 'base64:'.base64_encode(random_bytes(32)));

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();
});

it('neither issues nor accepts tokens without a usable token key', function (mixed $setting, ?string $previous): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $url = 'https://example.test/api/me';

    $proof = $key->proof('GET', $url, accessToken: $issued->token);

    Config::set('haztakki-auth.tokens.key', $setting === 'app key' ? Config::get('app.key') : $setting);

    Config::set('haztakki-auth.tokens.previous_keys', $previous === 'same' ? Config::get('haztakki-auth.tokens.key') : $previous);

    $this->call('GET', $url, server: [
        'HTTP_AUTHORIZATION' => 'DPoP '.$issued->token,
        'HTTP_DPOP' => $proof,
        'HTTP_ACCEPT' => 'application/json',
    ])
        ->assertUnauthorized()
        ->assertExactJson(['message' => 'Unauthenticated.', 'code' => 'invalid_token']);

    expect(fn (): NewDeviceToken => issueToken(User::factory()->create(), $key))->toThrow(TokenKeyException::class);
})
    ->with([
        'unset' => [null, null],
        'empty' => ['', null],
        'too short' => ['base64:'.base64_encode(random_bytes(16)), null],
        'not base64' => [str_repeat('k', 44), null],
        'the APP_KEY' => ['app key', null],
        'also a previous key' => ['base64:'.base64_encode(random_bytes(32)), 'same'],
        'a broken previous key' => ['base64:'.base64_encode(random_bytes(32)), 'base64:short'],
    ]);

it('generates a key of 32 random bytes in base64', function (): void {
    $key = TokenKeys::generate();

    expect($key)
        ->toStartWith('base64:')
        ->and(strlen(base64_decode(substr($key, 7), true)))
        ->toBe(32)
        ->and(TokenKeys::generate())
        ->not->toBe($key);
});

it('refuses tokens with the feature switched off', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    Config::set('haztakki-auth.features.api_tokens', false);

    callWithToken('GET', '/api/me', $issued->token, $key)->assertUnauthorized();

    expect(fn (): NewDeviceToken => issueToken(User::factory()->create(), $key))->toThrow(FeatureDisabledException::class);
});

it('never lets a token reach an exception report', function (): void {
    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    $tokenParameter = (new ReflectionClass(NewDeviceToken::class))
        ->getConstructor()
        ?->getParameters()[0];

    expect(print_r($issued, true))
        ->not->toContain($issued->token)
        ->and(var_export($tokenParameter?->getAttributes(SensitiveParameter::class), true))
        ->not->toBe('array (\n)');
});
