<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\TrustedDeviceService;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;

beforeEach(function (): void {
    Notification::fake();

    Config::set('haztakki-auth.features.trusted_devices', true);

    Route::middleware('auth:token')->group(function (): void {
        Route::post('/api/password', function (Request $request): array {
            App::make(PasswordService::class)->change($request->user(), 'a-new-long-password');

            return ['trust_key' => App::make(TrustedDeviceService::class)->renewedTrustKey()];
        });

        Route::post('/api/sign-out-others', function (Request $request): array {
            App::make(AccountSecurityService::class)->signOutOtherDevices($request->user(), CurrentDevice::for($request->user()), SignOutReason::SignedOut);

            return ['trust_key' => App::make(TrustedDeviceService::class)->renewedTrustKey()];
        });
    });

    $this->user = User::factory()
        ->withTwoFactor()
        ->create();

    $this->key = new DpopKey;

    $this->token = issueToken($this->user, $this->key)->token;

    $this->trustKey = App::make(TrustedDeviceService::class)->trustClient($this->user, $this->key->thumbprint());
});

function postKeepingTrust(string $path, string $token, DpopKey $key, ?string $trustKey): TestResponse
{
    $url = 'https://example.test'.$path;

    return test()->call('POST', $url, $trustKey === null ? [] : ['trust_key' => $trustKey], server: [
        'HTTP_AUTHORIZATION' => 'DPoP '.$token,
        'HTTP_DPOP' => $key->proof('POST', $url, accessToken: $token),
        'HTTP_ACCEPT' => 'application/json',
    ]);
}

function isTrustedApplication(User $user, ?string $trustKey, DpopKey $key): bool
{
    return App::make(TrustedDeviceService::class)->isTrustedClient($user->fresh(), $trustKey, $key->thumbprint());
}

it('keeps an application\'s trust when it changes its own password, until the same date', function (): void {
    $renewed = postKeepingTrust('/api/password', $this->token, $this->key, $this->trustKey)
        ->assertOk()
        ->json('trust_key');

    expect($renewed)
        ->toBeString()
        ->not->toBe($this->trustKey)
        ->and(isTrustedApplication($this->user, $renewed, $this->key))
        ->toBeTrue()
        ->and(isTrustedApplication($this->user, $this->trustKey, $this->key))
        ->toBeFalse();

    Date::setTestNow(Date::now()->addDays(29));

    expect(isTrustedApplication($this->user, $renewed, $this->key))->toBeTrue();

    Date::setTestNow(Date::now()->addDays(2));

    expect(isTrustedApplication($this->user, $renewed, $this->key))->toBeFalse();
});

it('keeps an application\'s trust when it signs the other devices out, and ends theirs', function (): void {
    $otherKey = new DpopKey;

    $othersTrust = App::make(TrustedDeviceService::class)->trustClient($this->user, $otherKey->thumbprint());

    $before = $this->user->fresh()->trusted_devices_token;

    $renewed = postKeepingTrust('/api/sign-out-others', $this->token, $this->key, $this->trustKey)
        ->assertOk()
        ->json('trust_key');

    expect(isTrustedApplication($this->user, $renewed, $this->key))
        ->toBeTrue()
        ->and(isTrustedApplication($this->user, $this->trustKey, $this->key))
        ->toBeFalse()
        ->and(isTrustedApplication($this->user, $othersTrust, $otherKey))
        ->toBeFalse()
        ->and($this->user->fresh()->trusted_devices_token)
        ->not->toBe($before);
});

it('makes the new trust key work only with the same DPoP key', function (): void {
    $renewed = postKeepingTrust('/api/password', $this->token, $this->key, $this->trustKey)->json('trust_key');

    expect(isTrustedApplication($this->user, $renewed, new DpopKey))->toBeFalse();
});

it('renews nothing when the application sends no trust key', function (): void {
    postKeepingTrust('/api/password', $this->token, $this->key, null)
        ->assertOk()
        ->assertJson(['trust_key' => null]);

    expect(isTrustedApplication($this->user, $this->trustKey, $this->key))->toBeFalse();
});

it('does not renew a trust key bound to another DPoP key', function (): void {
    $stolen = App::make(TrustedDeviceService::class)->trustClient($this->user, (new DpopKey)->thumbprint());

    postKeepingTrust('/api/password', $this->token, $this->key, $stolen)
        ->assertOk()
        ->assertJson(['trust_key' => null]);
});

it('does not renew another user\'s or an ended trust key', function (): void {
    $otherUser = User::factory()->create();

    $othersKey = App::make(TrustedDeviceService::class)->trustClient($otherUser, $this->key->thumbprint());

    postKeepingTrust('/api/sign-out-others', $this->token, $this->key, $othersKey)->assertJson(['trust_key' => null]);

    postKeepingTrust('/api/sign-out-others', $this->token, $this->key, 'made-up')->assertJson(['trust_key' => null]);
});

it('renews nothing while impersonating', function (): void {
    $this->mock(ImpersonationService::class)
        ->shouldReceive([
            'isImpersonating' => true,
            'impersonator' => User::factory()->create(),
        ]);

    postKeepingTrust('/api/password', $this->token, $this->key, $this->trustKey)
        ->assertOk()
        ->assertJson(['trust_key' => null]);
});

it('never gives a browser request a renewed trust key', function (): void {
    $this->actingAs($this->user);

    $request = Request::create('https://example.test/account', 'POST', ['trust_key' => $this->trustKey]);

    App::instance('request', $request);

    App::make(AccountSecurityService::class)->signOutOtherDevices($this->user, null, SignOutReason::SignedOut);

    expect(App::make(TrustedDeviceService::class)->renewedTrustKey($request))->toBeNull();
});

it('keeps trust when one request forgets the other devices twice', function (): void {
    Route::middleware('auth:token')->post('/api/password-and-others', function (Request $request): array {
        App::make(PasswordService::class)->change($request->user(), 'a-new-long-password');

        App::make(AccountSecurityService::class)->signOutOtherDevices($request->user(), CurrentDevice::for($request->user()), SignOutReason::SignedOut);

        return ['trust_key' => App::make(TrustedDeviceService::class)->renewedTrustKey()];
    });

    $renewed = postKeepingTrust('/api/password-and-others', $this->token, $this->key, $this->trustKey)
        ->assertOk()
        ->json('trust_key');

    expect(isTrustedApplication($this->user->fresh(), $renewed, $this->key))->toBeTrue();
});

it('keeps no trust for an application that signs itself out along with everything else', function (): void {
    Route::middleware('auth:token')->post('/api/sign-out-everywhere', function (Request $request): array {
        App::make(AccountSecurityService::class)->signOutEverywhere($request->user());

        return ['trust_key' => App::make(TrustedDeviceService::class)->renewedTrustKey()];
    });

    $renewed = postKeepingTrust('/api/sign-out-everywhere', $this->token, $this->key, $this->trustKey)
        ->assertOk()
        ->json('trust_key');

    expect($renewed)
        ->toBeNull()
        ->and(isTrustedApplication($this->user->fresh(), $this->trustKey, $this->key))
        ->toBeFalse();
});

it('hands back no trust key when securing the account, and leaves nothing trusted', function (): void {
    Route::middleware('auth:token')->post('/api/secure', function (Request $request): array {
        App::make(AccountSecurityService::class)->secureAccount($request->user());

        return [
            'trust_key' => App::make(TrustedDeviceService::class)->renewedTrustKey(),
            'trusted' => App::make(TrustedDeviceService::class)->isTrusted($request->user(), $request),
        ];
    });

    postKeepingTrust('/api/secure', $this->token, $this->key, $this->trustKey)
        ->assertOk()
        ->assertExactJson(['trust_key' => null, 'trusted' => false]);
});
