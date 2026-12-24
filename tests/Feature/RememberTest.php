<?php

declare(strict_types=1);

use Haztakki\Auth\Http\Middleware\TrackDeviceSession;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Rules\RememberChoice;
use Haztakki\Auth\Services\RememberService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\UserCookie;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Facades\Validator;
use Illuminate\Testing\TestResponse;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpFoundation\Cookie;

beforeEach(function (): void {
    Date::setTestNow(Date::now()->startOfSecond());

    Route::middleware(['web', TrackDeviceSession::class])->group(function (): void {
        Route::post('/sign-in', function (Request $request, SignInService $signInService): string {
            return $signInService->attemptPassword($request->string('email')->toString(), 'password', $request->input('remember'), $request)->name;
        });

        Route::post('/two-factor', function (Request $request, SignInService $signInService): string {
            $signInService->completeTwoFactorChallenge($request->string('code')->toString(), $request);

            return 'signed in';
        });

        Route::get('/who', fn (): string => (string) (Auth::id() ?? 'guest'));

        Route::post('/sign-out-others', function (Request $request): string {
            $request->user()->signOutOtherDevices();

            return 'ok';
        });
    });

    $this->user = User::factory()
        ->create();
});

/**
 * @param  array<string, string>  $cookies
 */
function newSession(array $cookies): void
{
    App::make('session')
        ->driver()
        ->flush();

    Auth::forgetGuards();

    test()->flushHeaders();

    test()->withCookies($cookies);
}

/**
 * @return array<string, string>
 */
function rememberCookies(TestResponse $response): array
{
    $recaller = Auth::guard()->getRecallerName();

    return [
        $recaller => (string) $response->getCookie($recaller)?->getValue(),
        'remember_choice' => (string) $response->getCookie('remember_choice')?->getValue(),
    ];
}

function minutesUntilExpiry(?Cookie $cookie): int
{
    return (int) round(($cookie?->getExpiresTime() - Date::now()->getTimestamp()) / 60);
}

it('remembers a sign-in for the chosen time', function (): void {
    $response = $this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => 'week',
    ])
        ->assertSee('SignedIn');

    expect(minutesUntilExpiry($response->getCookie(Auth::guard()->getRecallerName(), false)))
        ->toBe(60 * 24 * 7)
        ->and(minutesUntilExpiry($response->getCookie('remember_choice', false)))
        ->toBe(60 * 24 * 7);

    $device = DeviceSession::query()->sole();

    expect($device->remember_choice)
        ->toBe('week')
        ->and($device->isRemembered())
        ->toBeTrue()
        ->and($device->isRememberedForever())
        ->toBeFalse()
        ->and($device->remembered_until?->getTimestamp())
        ->toBe(
            Date::now()
                ->addWeek()
                ->getTimestamp(),
        );
});

it('remembers with the default choice when given true', function (): void {
    $response = $this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => true,
    ]);

    expect(minutesUntilExpiry($response->getCookie(Auth::guard()->getRecallerName(), false)))
        ->toBe(UserCookie::browserCookieLimitInMinutes())
        ->and(
            DeviceSession::query()
                ->sole()
                ->isRememberedForever(),
        )
        ->toBeTrue();
});

it('does not remember when given false', function (): void {
    $response = $this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => false,
    ]);

    expect($response->getCookie(Auth::guard()->getRecallerName(), false))
        ->toBeNull()
        ->and($response->getCookie('remember_choice', false))
        ->toBeNull()
        ->and(
            DeviceSession::query()
                ->sole()
                ->isRemembered(),
        )
        ->toBeFalse();
});

it('refuses a choice that is not configured', function (): void {
    App::make(RememberService::class)->resolve('year');
})
    ->throws(ValidationException::class);

it('signs a remembered browser back in until its choice ends', function (): void {
    Date::setTestNow('2026-12-01 09:00');

    $cookies = rememberCookies($this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => 'week',
    ]));

    Date::setTestNow('2026-12-07 09:00');

    newSession($cookies);

    $this->get('/who')->assertSee((string) $this->user->getKey());

    expect(
        DeviceSession::query()
            ->latest('id')
            ->first()?->remember_choice,
    )->toBe('week');

    Date::setTestNow('2026-12-08 09:01');

    newSession($cookies);

    $this->get('/who')->assertSee('guest');
});

it('leaves other devices remembered when signing a browser out for an expired choice', function (): void {
    Date::setTestNow('2026-12-01 09:00');

    $cookies = rememberCookies($this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => 'day',
    ]));

    $token = $this->user->fresh()?->getRememberToken();

    Date::setTestNow('2026-12-03 09:00');

    newSession($cookies);

    $this->get('/who')->assertSee('guest');

    expect($this->user->fresh()?->getRememberToken())->toBe($token);
});

it('does not sign a remember cookie without its choice back in', function (): void {
    $cookies = rememberCookies($this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => 'week',
    ]));

    unset($cookies['remember_choice']);

    newSession($cookies);

    $this->get('/who')->assertSee('guest');
});

it('does not accept a choice made for another account', function (): void {
    $otherUser = User::factory()
        ->create();

    $ours = rememberCookies($this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => 'week',
    ]));

    newSession([]);

    $theirs = rememberCookies($this->postJson('/sign-in', [
        'email' => $otherUser->email,
        'remember' => 'week',
    ]));

    newSession([
        Auth::guard()->getRecallerName() => $ours[Auth::guard()->getRecallerName()],
        'remember_choice' => $theirs['remember_choice'],
    ]);

    $this->get('/who')->assertSee('guest');
});

it('renews a forever choice each time it signs the browser back in', function (): void {
    Date::setTestNow('2026-01-01 09:00');

    $cookies = rememberCookies($this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => 'forever',
    ]));

    Date::setTestNow('2026-11-01 09:00');

    newSession($cookies);

    $response = $this->get('/who')->assertSee((string) $this->user->getKey());

    expect(minutesUntilExpiry($response->getCookie(Auth::guard()->getRecallerName(), false)))
        ->toBe(UserCookie::browserCookieLimitInMinutes())
        ->and(minutesUntilExpiry($response->getCookie('remember_choice', false)))
        ->toBe(UserCookie::browserCookieLimitInMinutes());
});

it('keeps the choice through the two-factor challenge', function (): void {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $this->postJson('/sign-in', [
        'email' => $user->email,
        'remember' => 'month',
    ])
        ->assertSee('TwoFactorRequired');

    $response = $this->postJson('/two-factor', [
        'code' => currentOtp(),
    ])
        ->assertSee('signed in');

    expect(minutesUntilExpiry($response->getCookie(Auth::guard()->getRecallerName(), false)))->toBe(60 * 24 * 30);
});

it('keeps the time this browser had left when signing out other devices', function (): void {
    Date::setTestNow('2026-12-01 09:00');

    $this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => 'week',
    ]);

    Date::setTestNow('2026-12-03 09:00');

    $response = $this->postJson('/sign-out-others');

    expect(minutesUntilExpiry($response->getCookie(Auth::guard()->getRecallerName(), false)))->toBe(60 * 24 * 5);
});

it('gives a sign-in the package did not make the default choice', function (): void {
    Config::set('haztakki-auth.remember.default', 'day');

    Route::middleware('web')->post('/other-sign-in', function (): string {
        Auth::login(User::query()->firstOrFail(), true);

        return 'ok';
    });

    $response = $this->post('/other-sign-in');

    expect(minutesUntilExpiry($response->getCookie(Auth::guard()->getRecallerName(), false)))
        ->toBe(60 * 24)
        ->and(Session::get('haztakki-auth.remember'))
        ->toBe([
            'choice' => 'day',
            'until' => Date::now()
                ->addDay()
                ->getTimestamp(),
        ]);
});

it('accepts only configured choices in the rule', function (mixed $value, bool $passes): void {
    expect(Validator::make(['remember' => $value], ['remember' => [new RememberChoice]])->passes())->toBe($passes);
})
    ->with([
        'a choice' => ['week', true],
        'forever' => ['forever', true],
        'another word' => ['year', false],
        'a boolean' => [true, false],
    ]);

it('needs remember choices to be minutes above zero or null', function (): void {
    Config::set('haztakki-auth.remember.choices_in_minutes', [
        'never' => 0,
    ]);

    App::make(RememberService::class)->resolve('never');
})
    ->throws(LogicException::class);

it('forgets the remember choice when signing out', function (): void {
    $this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => 'week',
    ]);

    Route::middleware('web')->post('/sign-out', function (SignInService $signInService): string {
        $signInService->signOut();

        return 'ok';
    });

    $response = $this->post('/sign-out');

    expect($response->getCookie('remember_choice', false)?->getExpiresTime())->toBeLessThan(Date::now()->getTimestamp());
});

it('logs neither a sign-in nor a sign-out for a refused remember cookie', function (): void {
    Date::setTestNow('2026-12-01 09:00');

    $cookies = rememberCookies($this->postJson('/sign-in', [
        'email' => $this->user->email,
        'remember' => 'day',
    ]));

    Date::setTestNow('2026-12-03 09:00');

    newSession($cookies);

    $this->get('/who')->assertSee('guest');

    expect(
        $this->user->securityEvents()
            ->where('type', 'signed_in')
            ->count(),
    )
        ->toBe(1)
        ->and(
            $this->user->securityEvents()
                ->where('type', 'signed_out')
                ->exists(),
        )
        ->toBeFalse();
});

it('still signs in after a refused remember cookie in the same request', function (): void {
    $this->user->setRememberToken('stale-token');

    $this->user->save();

    App::make('request')->setLaravelSession(App::make('session')->driver());

    App::make('request')->cookies->set(Auth::guard()->getRecallerName(), $this->user->getKey().'|stale-token|'.$this->user->getAuthPassword());

    Auth::forgetGuards();

    expect(Auth::check())->toBeFalse();

    App::make(SignInService::class)->attemptPassword($this->user->email, 'password', 'week', App::make('request'));

    expect(Session::has(Auth::guard()->getName()))
        ->toBeTrue()
        ->and(
            $this->user->securityEvents()
                ->where('type', 'signed_in')
                ->count(),
        )
        ->toBe(1);

    expect(
        $this->user->securityEvents()
            ->where('type', 'signed_in')
            ->sole()->details,
    )->not->toHaveKey('by_remember_cookie');
});

it('keeps the remember choice when Octane serves the request from a copy of the application', function (): void {
    $user = User::factory()->create();

    Session::start();

    $sandbox = clone App::getFacadeRoot();

    $sandbox->instance('app', $sandbox);

    $sandbox->instance(Container::class, $sandbox);

    Container::setInstance($sandbox);

    Facade::clearResolvedInstances();

    Facade::setFacadeApplication($sandbox);

    $sandbox->make(SignInService::class)->attemptPassword($user->email, 'password', 'day', $sandbox->make(Request::class));

    expect(Session::get('haztakki-auth.remember')['choice'] ?? null)->toBe('day');
});
