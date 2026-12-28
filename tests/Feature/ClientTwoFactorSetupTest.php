<?php

declare(strict_types=1);

use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Session;
use Illuminate\Testing\TestResponse;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function (): void {
    Notification::fake();

    Route::middleware('auth:token')->group(function (): void {
        Route::post('/api/identity', function (Request $request): array {
            App::make(IdentityConfirmationService::class)->confirmPassword($request->user(), 'password');

            return [];
        });

        Route::post('/api/two-factor', function (Request $request): array {
            App::make(TwoFactorService::class)->enable($request->user());

            return ['secret' => App::make(TwoFactorService::class)->secret($request->user())];
        });

        Route::get('/api/two-factor', fn (Request $request): array => ['secret' => App::make(TwoFactorService::class)->secret($request->user())]);

        Route::post('/api/two-factor/{code}', function (Request $request, string $code): array {
            App::make(TwoFactorService::class)->confirm($request->user(), $code);

            return [];
        });
    });

    $this->user = User::factory()->create();

    $this->key = new DpopKey;

    $this->token = issueToken($this->user, $this->key)->token;
});

// A real application sends no cookie, so no request finds a session that another left behind.
function applicationRequest(string $method, string $path, ?string $token = null, ?DpopKey $key = null): TestResponse
{
    Session::flush();

    return callWithToken($method, $path, $token ?? test()->token, $key ?? test()->key);
}

it('sets two-factor up from an application over separate requests', function (): void {
    applicationRequest('POST', '/api/identity')->assertOk();

    $secret = applicationRequest('POST', '/api/two-factor')->assertOk()->json('secret');

    expect($secret)
        ->toBeString()
        ->and(applicationRequest('GET', '/api/two-factor')->json('secret'))
        ->toBe($secret)
        ->and(applicationRequest('POST', '/api/two-factor')->json('secret'))
        ->toBe($secret);

    applicationRequest('POST', '/api/two-factor/'.(new Google2FA)->getCurrentOtp($secret))->assertOk();

    expect($this->user->fresh()->hasConfirmedTwoFactor())
        ->toBeTrue()
        ->and($this->user->deviceSessions()->sole())
        ->two_factor_setup->toBeNull()
        ->two_factor_setup_at->toBeNull();
});

it('lets only the application that started setting two-factor up finish it', function (): void {
    $otherKey = new DpopKey;

    $otherToken = issueToken($this->user, $otherKey)->token;

    applicationRequest('POST', '/api/identity')->assertOk();

    $secret = applicationRequest('POST', '/api/two-factor')->json('secret');

    expect(applicationRequest('GET', '/api/two-factor', $otherToken, $otherKey)->json('secret'))->toBeNull();

    applicationRequest('POST', '/api/two-factor/'.(new Google2FA)->getCurrentOtp($secret), $otherToken, $otherKey)->assertUnprocessable();

    expect($this->user->fresh()->hasConfirmedTwoFactor())->toBeFalse();
});

it('forgets a setup an application never finished once a session would have ended', function (): void {
    Config::set('session.lifetime', 60);

    applicationRequest('POST', '/api/identity')->assertOk();

    applicationRequest('POST', '/api/two-factor')->assertOk();

    $this->travel(61)->minutes();

    expect(applicationRequest('GET', '/api/two-factor')->assertOk()->json('secret'))->toBeNull();
});

it('never shows how a setup is remembered', function (): void {
    expect($this->user->deviceSessions()->sole()->toArray())->not->toHaveKeys(['two_factor_setup', 'two_factor_setup_at']);
});
