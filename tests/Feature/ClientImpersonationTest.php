<?php

declare(strict_types=1);

use Haztakki\Auth\Events\DeviceTokenIssued;
use Haztakki\Auth\Events\ImpersonationEnded;
use Haztakki\Auth\Events\ImpersonationStarted;
use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Http\Middleware\RefuseWhileImpersonating;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\SecurityEvent;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Session;
use Illuminate\Validation\ValidationException;

beforeEach(function (): void {
    Notification::fake();

    Config::set('haztakki-auth.features.impersonation', true);

    $this->administrator = User::factory()->create();

    $this->user = User::factory()->create();

    $this->adminKey = new DpopKey;

    $this->otherKey = new DpopKey;

    $this->adminToken = issueToken($this->administrator, $this->adminKey);

    Route::middleware('auth:token')->group(function (): void {
        Route::post('/api/impersonations/{id}', fn (string $id, ImpersonationService $service, Request $request): array => [
            'handover' => $service->prepareForClient(Auth::user(), User::query()->findOrFail($id), $request->input('abilities')),
        ]);

        Route::get('/api/me', fn (ImpersonationService $service): array => [
            'id' => Auth::id(),
            'impersonator' => $service->impersonator()?->getKey(),
        ]);

        Route::post('/api/password', function (): void {
            Auth::user()->changePassword('a-new-password-123');
        });

        Route::post('/api/guarded', fn (): string => 'done')->middleware(RefuseWhileImpersonating::class);

        Route::post('/api/stop', fn (ImpersonationService $service): array => ['id' => $service->stop()?->getKey(), 'signedIn' => Auth::check()]);

        Route::post('/api/sign-out', function (SignInService $service): void {
            $service->signOut();
        });
    });
});

function handover(): string
{
    return callWithToken('POST', '/api/impersonations/'.test()->user->getKey(), test()->adminToken->token, test()->adminKey)
        ->assertOk()
        ->json('handover');
}

function impersonate(?string $handover = null): string
{
    $handover ??= handover();

    return App::make(ImpersonationService::class)->startForClient(
        $handover,
        new Client('Another application', 'web', dpopJkt: test()->otherKey->thumbprint()),
        signInRequest('/api/impersonation'),
    )->token;
}

it('lets an administrator act as someone in another application', function (): void {
    Event::fake([DeviceTokenIssued::class, ImpersonationStarted::class]);

    $token = impersonate();

    callWithToken('GET', '/api/me', $token, $this->otherKey)
        ->assertOk()
        ->assertExactJson(['id' => $this->user->getKey(), 'impersonator' => $this->administrator->getKey()]);

    callWithToken('GET', '/api/me', $this->adminToken->token, $this->adminKey)
        ->assertExactJson(['id' => $this->administrator->getKey(), 'impersonator' => null]);

    Event::assertNotDispatched(DeviceTokenIssued::class);

    Event::assertDispatched(ImpersonationStarted::class, fn (ImpersonationStarted $event): bool => $event->user->is($this->user) && $event->impersonator->is($this->administrator));
});

it('swaps a handover once', function (): void {
    $handover = handover();

    impersonate($handover);

    impersonate($handover);
})
    ->throws(ValidationException::class);

it('keeps the handover when the other application is refused, so it can try again', function (): void {
    impersonate();

    $handover = handover();

    $first = DeviceSession::query()->whereNotNull('impersonator_id')->sole();

    CurrentDevice::useToken($first);

    expect(fn (): string => impersonate($handover))->toThrow(ImpersonationException::class);

    CurrentDevice::forgetToken();

    expect(impersonate($handover))->toBeString();
});

it('keeps the handover when the other application has no key of its own', function (): void {
    $handover = handover();

    expect(fn (): mixed => App::make(ImpersonationService::class)->startForClient($handover, new Client('Another application', 'web'), signInRequest()))
        ->toThrow(DpopException::class)
        ->and(impersonate($handover))->toBeString();
});

it('refuses abilities that can\'t be given before making a handover', function (): void {
    CurrentDevice::useToken($this->adminToken->device);

    App::make(ImpersonationService::class)->prepareForClient($this->administrator, $this->user, ['Not An Ability']);
})
    ->throws(InvalidArgumentException::class, 'A token ability is');

it('refuses a handover that has run out', function (): void {
    $handover = handover();

    Date::setTestNow(Date::now()->addSeconds(61));

    impersonate($handover);
})
    ->throws(ValidationException::class);

it('refuses a handover once the administrator has signed out or changed their password', function (Closure $change): void {
    $handover = handover();

    $change($this->administrator);

    impersonate($handover);
})
    ->with([
        'signed out' => [fn (User $administrator) => DeviceSession::query()->where('user_id', $administrator->getKey())->delete()],
        'new password' => [fn (User $administrator) => $administrator->forceFill(['password' => 'another-password'])->save()],
    ])
    ->throws(ValidationException::class);

it('never takes a handover for a sign-in challenge', function (): void {
    App::make(SignInService::class)
        ->forClient(new Client('Another application', dpopJkt: $this->otherKey->thumbprint()))
        ->completeTwoFactorChallenge(handover(), '123456', signInRequest());
})
    ->throws(ValidationException::class);

it('names the administrator in the log for everything done meanwhile', function (): void {
    $token = impersonate();

    callWithToken('POST', '/api/password', $token, $this->otherKey)->assertOk();

    callWithToken('POST', '/api/stop', $token, $this->otherKey)
        ->assertOk()
        ->assertExactJson(['id' => $this->administrator->getKey(), 'signedIn' => false]);

    $entries = $this->user->securityEvents()->get();

    expect($entries->pluck('type')->all())
        ->toBe(['impersonation_ended', 'password_changed', 'impersonation_started'])
        ->and($entries->every(fn (SecurityEvent $entry): bool => $entry->impersonator_id === $this->administrator->getKey()))
        ->toBeTrue();
});

it('stops the token and leaves the administrator signed in', function (): void {
    $token = impersonate();

    callWithToken('POST', '/api/sign-out', $token, $this->otherKey)->assertOk();

    callWithToken('GET', '/api/me', $token, $this->otherKey)->assertUnauthorized();

    callWithToken('GET', '/api/me', $this->adminToken->token, $this->adminKey)->assertOk();
});

it('ends when the administrator\'s own device is signed out', function (): void {
    Event::fake([ImpersonationEnded::class]);

    $token = impersonate();

    callWithToken('POST', '/api/sign-out', $this->adminToken->token, $this->adminKey)->assertOk();

    callWithToken('GET', '/api/me', $token, $this->otherKey)->assertUnauthorized();

    Event::assertDispatchedTimes(ImpersonationEnded::class, 1);
});

it('ends when the administrator\'s device is gone without being signed out', function (): void {
    $token = impersonate();

    DeviceSession::query()->whereKey($this->adminToken->device->getKey())->delete();

    callWithToken('GET', '/api/me', $token, $this->otherKey)->assertUnauthorized();

    expect(DeviceSession::query()->where('impersonator_id', $this->administrator->getKey())->exists())->toBeFalse();
});

it('ends when the administrator\'s account is secured or deleted', function (Closure $change): void {
    $token = impersonate();

    $change($this->administrator);

    callWithToken('GET', '/api/me', $token, $this->otherKey)->assertUnauthorized();
})
    ->with([
        'secured' => [fn (User $administrator) => App::make(AccountSecurityService::class)->secureAccount($administrator)],
        'deleted' => [fn (User $administrator) => $administrator->delete()],
    ]);

it('ends after its hour, and when impersonation is switched off', function (Closure $change): void {
    $token = impersonate();

    $change();

    callWithToken('GET', '/api/me', $token, $this->otherKey)->assertUnauthorized();
})
    ->with([
        'an hour' => [fn () => Date::setTestNow(Date::now()->addMinutes(61))],
        'switched off' => [fn () => Config::set('haztakki-auth.features.impersonation', false)],
    ]);

it('needs the other application\'s own key', function (): void {
    callWithToken('GET', '/api/me', impersonate(), $this->adminKey)->assertUnauthorized();
});

it('gives the person no device, alert, or recognised device', function (): void {
    impersonate();

    expect($this->user->activeDevices())
        ->toBeEmpty()
        ->and($this->user->recognisedDevices()->exists())
        ->toBeFalse();

    Notification::assertNothingSentTo($this->user);
});

it('refuses what the application keeps from an administrator', function (): void {
    callWithToken('POST', '/api/guarded', impersonate(), $this->otherKey)
        ->assertForbidden()
        ->assertJson(['code' => 'not_while_impersonating']);

    callWithToken('POST', '/api/guarded', $this->adminToken->token, $this->adminKey)->assertOk();
});

it('gives the token the abilities the administrator\'s request chose', function (): void {
    Route::middleware('auth:token')->post('/api/limited/{id}', fn (string $id, ImpersonationService $service): array => [
        'handover' => $service->prepareForClient(Auth::user(), User::query()->findOrFail($id), ['account:read']),
    ]);

    $handover = callWithToken('POST', '/api/limited/'.$this->user->getKey(), $this->adminToken->token, $this->adminKey)->json('handover');

    impersonate($handover);

    expect(DeviceSession::query()->whereNotNull('impersonator_id')->sole()->abilities)->toBe(['account:read']);
});

it('never starts from an impersonation, or for the administrator', function (Closure $start): void {
    $start();
})
    ->with([
        'a second one' => [function (): void {
            $token = impersonate();

            test()->withoutExceptionHandling();

            callWithToken('POST', '/api/impersonations/'.User::factory()->create()->getKey(), $token, test()->otherKey);
        }],
        'themselves' => [function (): void {
            test()->withoutExceptionHandling();

            callWithToken('POST', '/api/impersonations/'.test()->administrator->getKey(), test()->adminToken->token, test()->adminKey);
        }],
    ])
    ->throws(ImpersonationException::class);

it('starts from an administrator\'s browser too', function (): void {
    App::make(SignInService::class)->signInWithoutChallenge($this->administrator, false, tap(request(), fn (Request $request) => $request->setLaravelSession(App::make('session.store'))));

    expect(CurrentDevice::for($this->administrator))->toBeInstanceOf(DeviceSession::class);

    $token = impersonate(App::make(ImpersonationService::class)->prepareForClient($this->administrator, $this->user));

    callWithToken('GET', '/api/me', $token, $this->otherKey)->assertJson(['id' => $this->user->getKey()]);
});

it('ends when the administrator signs out of a browser whose session\'s ID has changed since', function (): void {
    $request = tap(request(), fn (Request $request) => $request->setLaravelSession(App::make('session.store')));

    App::make(SignInService::class)->signInWithoutChallenge($this->administrator, false, $request);

    $handover = App::make(ImpersonationService::class)->prepareForClient($this->administrator, $this->user);

    $token = App::make(ImpersonationService::class)->startForClient($handover, new Client('Another application', dpopJkt: $this->otherKey->thumbprint()), signInRequest());

    Session::regenerate();

    App::make(DeviceSessionService::class)->start($this->administrator, $request);

    expect($this->administrator->deviceSessions()->whereNotNull('session_id')->sole()->session_id)->toBe(Session::getId());

    App::make(SignInService::class)->signOut();

    callWithToken('GET', '/api/me', $token->token, $this->otherKey)->assertUnauthorized();
});

it('needs impersonation switched on', function (): void {
    Config::set('haztakki-auth.features.impersonation', false);

    App::make(ImpersonationService::class)->prepareForClient($this->administrator, $this->user);
})
    ->throws(FeatureDisabledException::class);
