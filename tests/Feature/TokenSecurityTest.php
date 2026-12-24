<?php

declare(strict_types=1);

use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\SecurityEvent;
use Haztakki\Auth\Services\DeviceTokenService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Support\DeviceName;
use Haztakki\Auth\Support\TokenKeys;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;

beforeEach(function (): void {
    Route::middleware('auth:token')->group(function (): void {
        Route::post('/api/confirm', function (Request $request): array {
            App::make(IdentityConfirmationService::class)->confirmPassword($request->user(), $request->string('password')->toString());

            return ['confirmed' => true];
        });

        Route::post('/api/confirm-code', function (Request $request): array {
            App::make(IdentityConfirmationService::class)->confirmTwoFactorCode($request->user(), $request->string('code')->toString());

            return ['confirmed' => true];
        });

        Route::get('/api/confirmed', fn (Request $request): array => ['confirmed' => App::make(IdentityConfirmationService::class)->isConfirmed($request->user())]);

        Route::post('/api/two-factor/off', fn (): array => ['ok' => true])->middleware(RequireSecondFactor::class);

        Route::post('/api/impersonate', function (Request $request): array {
            App::make(ImpersonationService::class)->start(
                $request->user(),
                User::query()
                    ->whereKeyNot($request->user()->getKey())
                    ->firstOrFail(),
            );

            return ['ok' => true];
        });
    });
});

function postWithToken(string $path, string $token, DpopKey $key, array $payload = []): TestResponse
{
    $url = 'https://example.test'.$path;

    return test()->postJson($url, $payload, [
        'Authorization' => 'DPoP '.$token,
        'DPoP' => $key->proof('POST', $url, accessToken: $token),
    ]);
}

it('counts confirming who you are in one application only for that application', function (): void {
    $user = User::factory()->create();

    $key = new DpopKey;

    $first = issueToken($user, $key);

    $second = issueToken($user, $key);

    postWithToken('/api/confirm', $first->token, $key, ['password' => 'password'])->assertOk();

    callWithToken('GET', '/api/confirmed', $first->token, $key)->assertJson(['confirmed' => true]);

    callWithToken('GET', '/api/confirmed', $second->token, $key)->assertJson(['confirmed' => false]);

    expect($first->device->fresh()->confirmed_at)
        ->not->toBeNull()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmed($user))
        ->toBeFalse();
});

it('ends a token\'s confirmation after the password timeout', function (): void {
    $user = User::factory()->create();

    $key = new DpopKey;

    $token = issueToken($user, $key);

    postWithToken('/api/confirm', $token->token, $key, ['password' => 'password'])->assertOk();

    $this->travel(181)->minutes();

    callWithToken('GET', '/api/confirmed', $token->token, $key)->assertJson(['confirmed' => false]);
});

it('tells an application in JSON to confirm with a second factor, whatever it accepts', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $key = new DpopKey;

    $token = issueToken($user, $key);

    $url = 'https://example.test/api/two-factor/off';

    $this->post($url, [], ['Authorization' => 'DPoP '.$token->token, 'DPoP' => $key->proof('POST', $url, accessToken: $token->token)])
        ->assertStatus(423)
        ->assertJson(['code' => 'identity_confirmation_required', 'method' => 'second_factor']);

    postWithToken('/api/confirm', $token->token, $key, ['password' => 'password'])->assertOk();

    postWithToken('/api/two-factor/off', $token->token, $key)->assertStatus(423);

    postWithToken('/api/confirm-code', $token->token, $key, ['code' => currentOtp()])->assertOk();

    postWithToken('/api/two-factor/off', $token->token, $key)->assertOk();
});

it('never starts impersonation from an application', function (): void {
    Config::set('haztakki-auth.features.impersonation', true);

    $this->withoutExceptionHandling();

    $user = User::factory()->create();

    User::factory()->create();

    $key = new DpopKey;

    $token = issueToken($user, $key);

    postWithToken('/api/impersonate', $token->token, $key);
})
    ->throws(ImpersonationException::class);

it('notes in the security log which application did something', function (): void {
    Config::set('haztakki-auth.features.security_log', true);

    $user = User::factory()->create();

    $key = new DpopKey;

    $token = issueToken($user, $key);

    postWithToken('/api/confirm', $token->token, $key, ['password' => 'password'])->assertOk();

    expect(
        SecurityEvent::query()
            ->where('type', 'identity_confirmed')
            ->sole()->impersonator_id,
    )->toBeNull();
});

it('signs out one user\'s applications, or everyone\'s, with revoke-tokens, and leaves browsers alone', function (): void {
    $user = User::factory()->create();

    $otherUser = User::factory()->create();

    issueToken($user, new DpopKey);

    issueToken($otherUser, new DpopKey);

    $browser = DeviceSession::factory()
        ->for($user)
        ->create();

    $this->artisan('haztakki:auth:revoke-tokens', ['user' => $user->identifier()])
        ->expectsOutputToContain('Revoked 1 token.')
        ->assertSuccessful();

    expect(
        DeviceSession::query()
            ->whereNotNull('token_hash')
            ->count(),
    )->toBe(1);

    $this->artisan('haztakki:auth:revoke-tokens', ['user' => 'nobody'])->assertFailed();

    $this->artisan('haztakki:auth:revoke-tokens')
        ->expectsConfirmation('Sign out every application of every user?', 'no')
        ->assertFailed();

    $this->artisan('haztakki:auth:revoke-tokens', ['--force' => true])
        ->expectsOutputToContain('Revoked 1 token.')
        ->assertSuccessful();

    expect(
        DeviceSession::query()
            ->whereNotNull('token_hash')
            ->count(),
    )
        ->toBe(0)
        ->and($browser->fresh())
        ->not->toBeNull();
});

it('prints a new key with token-key and writes nothing', function (): void {
    $this->artisan('haztakki:auth:token-key')
        ->expectsOutputToContain('base64:')
        ->assertSuccessful();

    expect(Config::get('haztakki-auth.tokens.key'))->toBe('base64:'.base64_encode(str_repeat("\x07", 32)));
});

it('counts tokens under older keys with token-key:status, and fails on a bad key', function (): void {
    $user = User::factory()->create();

    issueToken($user, new DpopKey);

    $old = Config::get('haztakki-auth.tokens.key');

    Config::set('haztakki-auth.tokens.key', TokenKeys::generate());

    Config::set('haztakki-auth.tokens.previous_keys', $old);

    $this->artisan('haztakki:auth:token-key:status')
        ->expectsOutputToContain('Tokens under an older key')
        ->assertSuccessful();

    expect(App::make(DeviceTokenService::class)->keyStatus()['other_count'])->toBe(1);

    Config::set('haztakki-auth.tokens.key', 'short');

    $this->artisan('haztakki:auth:token-key:status')->assertFailed();
});

it('names an application by its device and application, and drops odd characters', function (): void {
    $user = User::factory()->create();

    expect(DeviceName::for(issueToken($user, new DpopKey)->device))
        ->toBe('Pixel 9 · Notes for Android')
        ->and(DeviceName::for(
            DeviceSession::factory()
                ->token()
                ->named("Evil\u{202E}App\n")
                ->for($user)
                ->make(),
        ))
        ->toBe('Evil App')
        ->and(DeviceName::for(
            DeviceSession::factory()
                ->for($user)
                ->make(['user_agent' => 'Mozilla/5.0 (Macintosh) Firefox/120']),
        ))
        ->toBe('Firefox on macOS');
});
