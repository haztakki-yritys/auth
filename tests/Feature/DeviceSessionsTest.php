<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\DeviceSessionEnded;
use Haztakki\Auth\Events\SignOutBroadcast;
use Haztakki\Auth\Http\Middleware\HandleRemoteSignOut;
use Haztakki\Auth\Http\Middleware\TrackDeviceSession;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\SignOutNoticeService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Session;

it('signs out other devices on a password change and leaves a notice for them', function (): void {
    Notification::fake();

    Event::fake([
        DeviceSessionEnded::class,
    ]);

    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherSession = DeviceSession::factory()
        ->for($user)
        ->create();

    App::make(AccountSecurityService::class)->passwordChanged($user, $current, SignOutReason::PasswordChanged);

    expect(
        DeviceSession::query()
            ->pluck('session_id')
            ->all(),
    )
        ->toBe([
            $current->session_id,
        ])
        ->and(App::make(SignOutNoticeService::class)->forSession($otherSession->session_id)['reason'] ?? null)
        ->toBe(SignOutReason::PasswordChanged);

    Event::assertDispatchedTimes(DeviceSessionEnded::class, 1);

    Event::assertDispatched(DeviceSessionEnded::class, fn (DeviceSessionEnded $event): bool => $event->reason === DeviceSessionEndReason::SignedOutRemotely
        && $event->deviceSession->is($otherSession));

    Notification::assertSentTo($user, PasswordChanged::class);
});

it('signs a device out by its identifier but never the current one', function (string $identifier): void {
    useIdentifier($identifier);

    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherSession = DeviceSession::factory()
        ->for($user)
        ->create();

    $accountSecurityService = App::make(AccountSecurityService::class);

    $accountSecurityService->signOutDevice($user, $current->identifier(), $current);

    $accountSecurityService->signOutDevice($user, $otherSession->identifier(), $current, 'Lost phone');

    expect(
        DeviceSession::query()
            ->pluck('session_id')
            ->all(),
    )
        ->toBe([
            $current->session_id,
        ])
        ->and(App::make(SignOutNoticeService::class)->forSession($otherSession->session_id)['note'] ?? null)
        ->toBe('Lost phone');
})
    ->with([
        'id',
        'uuid',
        'ulid',
        'sqid',
    ]);

it('stops a signed-out device\'s remember me cookie signing it back in', function (): void {
    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherSession = DeviceSession::factory()
        ->for($user)
        ->create();

    $oldToken = $user->remember_token;

    App::make(AccountSecurityService::class)->signOutDevice($user, $otherSession, $current);

    expect($user->fresh()?->remember_token)->not->toBe($oldToken);
});

it('renews the remember me cookie of the browser doing the sign-out', function (): void {
    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    DeviceSession::factory()
        ->for($user)
        ->create();

    $recaller = Auth::guard()->getRecallerName();

    Auth::login($user);

    Request::instance()->cookies->set($recaller, 'old');

    App::make(AccountSecurityService::class)->signOutOtherDevices($user, $current, SignOutReason::SignedOut);

    expect(Cookie::queued($recaller)?->getValue())->toStartWith($user->getKey().'|'.$user->fresh()?->remember_token.'|');
});

it('records the device straight away on signing in', function (): void {
    $user = User::factory()
        ->create();

    $request = Request::instance();

    $request->setLaravelSession(Session::driver());

    App::make(SignInService::class)->signInWithoutChallenge($user, false, $request);

    expect(
        $user->deviceSessions()
            ->pluck('session_id')
            ->all(),
    )->toBe([
        Session::getId(),
    ]);
});

it('signs out every request of a session with a sign-out notice until the session would expire', function (): void {
    $signOutNoticeService = App::make(SignOutNoticeService::class);

    $signOutNoticeService->record('signed-out-session', SignOutReason::SignedOut);

    expect($signOutNoticeService->forSession('signed-out-session'))
        ->not->toBeNull()
        ->and($signOutNoticeService->forSession('signed-out-session'))
        ->not->toBeNull();

    $this->travel(Config::integer('session.lifetime') + 1)->minutes();

    expect($signOutNoticeService->forSession('signed-out-session'))->toBeNull();
});

it('names the signed-out devices by identifier in the sign-out broadcast, never by session', function (): void {
    $announced = [];

    App::bind(SignOutBroadcast::class, function (Application $application, array $parameters) use (&$announced): SignOutBroadcast {
        return $announced[] = new SignOutBroadcast(...$parameters);
    });

    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $lost = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherSession = DeviceSession::factory()
        ->for($user)
        ->create();

    $accountSecurityService = App::make(AccountSecurityService::class);

    $accountSecurityService->signOutDevice($user, $lost->identifier(), $current);

    $accountSecurityService->signOutOtherDevices($user, $current, SignOutReason::SignedOut);

    expect(array_map(fn (SignOutBroadcast $event): array => $event->broadcastWith(), $announced))
        ->toBe([
            ['devices' => [$lost->identifier()]],
            ['devices' => [$otherSession->identifier()]],
        ])
        ->and(json_encode($announced))
        ->not->toContain($lost->session_id);
});

it('knows which device a user is using now', function (): void {
    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create([
            'session_id' => Session::getId(),
        ]);

    DeviceSession::factory()
        ->for($user)
        ->create();

    expect($user->currentDevice()?->is($current))->toBeTrue();
});

it('stops remember cookies on signing out other devices, even when no other device is listed', function (): void {
    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $oldToken = $user->remember_token;

    App::make(AccountSecurityService::class)->signOutOtherDevices($user, $current, SignOutReason::SignedOut);

    expect($user->fresh()?->remember_token)->not->toBe($oldToken);
});

it('leaves the remember token alone when a device is signed out from elsewhere', function (): void {
    $user = User::factory()
        ->create(['remember_token' => 'shared-token']);

    Auth::login($user);

    App::make(SignInService::class)->signOutThisDevice();

    expect($user->fresh()?->remember_token)
        ->toBe('shared-token')
        ->and(Auth::check())
        ->toBeFalse();
});

it('still signs the session out with a sign-out notice of an unknown reason', function (): void {
    Cache::put('remote-sign-out.session.old-session', ['reason' => 'no_longer_a_reason', 'note' => null], Date::now()->addHour());

    expect(App::make(SignOutNoticeService::class)->forSession('old-session')['reason'] ?? null)->toBe(SignOutReason::SignedOut);
});

it('hides a device\'s session when it\'s turned into JSON', function (): void {
    $device = DeviceSession::factory()
        ->for(User::factory())
        ->create();

    expect($device->toArray())->not->toHaveKeys(['session_id', 'user_id']);
});

it('ends someone\'s remember cookies when signing them out everywhere without device sessions', function (): void {
    Config::set('haztakki-auth.features.device_sessions', false);

    $user = User::factory()->create(['remember_token' => 'old-token']);

    App::make(AccountSecurityService::class)->signOutEverywhere($user);

    expect($user->fresh()?->remember_token)->not->toBe('old-token');
});

it('ends every session with a notice when signing someone out everywhere', function (): void {
    $user = User::factory()->create(['remember_token' => 'old-token']);

    $sessions = DeviceSession::factory()
        ->for($user)
        ->count(2)
        ->create();

    App::make(AccountSecurityService::class)->signOutEverywhere($user);

    expect(
        DeviceSession::query()
            ->where('user_id', $user->getKey())
            ->exists(),
    )
        ->toBeFalse()
        ->and($user->fresh()?->remember_token)
        ->not->toBe('old-token')
        ->and($sessions->every(fn (DeviceSession $session): bool => App::make(SignOutNoticeService::class)->forSession($session->session_id) !== null))
        ->toBeTrue();
});

it('signs a device signed out from elsewhere out on its next request, with its note', function (): void {
    Route::middleware(['web', HandleRemoteSignOut::class])->get('/dashboard', fn (): string => (string) Session::getId());

    $user = User::factory()
        ->create();

    $sessionId = $this->actingAs($user)
        ->get('/dashboard')
        ->getContent();

    App::make(SignOutNoticeService::class)->record((string) $sessionId, SignOutReason::SignedOut, 'Lost phone');

    $response = $this->withCookie(Config::string('session.cookie'), (string) $sessionId)->get('/dashboard');

    $response->assertRedirectContains('signed_out=signed_out');

    parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);

    expect(App::make(SignOutNoticeService::class)->findNote($query['note'] ?? null))
        ->toBe('Lost phone')
        ->and(Auth::check())
        ->toBeFalse();
});

it('lets a request carry on when there is no sign-out notice', function (): void {
    Route::middleware(['web', HandleRemoteSignOut::class])->get('/dashboard', fn (): string => 'dashboard');

    $this->actingAs(User::factory()->create())
        ->get('/dashboard')
        ->assertOk()
        ->assertSee('dashboard');
});

it('only writes a device\'s last activity again after the refresh interval', function (): void {
    Config::set('haztakki-auth.device_sessions.refresh_interval_in_seconds', 60);

    $user = User::factory()->create();

    $deviceSessionService = App::make(DeviceSessionService::class);

    $deviceSessionService->touch($user, 'session-a', '127.0.0.1', 'Agent');

    $first = DeviceSession::query()
        ->where('session_id', 'session-a')
        ->value('last_activity');

    Date::setTestNow(Date::now()->addSeconds(30));

    $deviceSessionService->touch($user, 'session-a', '127.0.0.1', 'Agent');

    expect(
        DeviceSession::query()
            ->where('session_id', 'session-a')
            ->value('last_activity'),
    )->toBe($first);

    Date::setTestNow(Date::now()->addSeconds(31));

    $deviceSessionService->touch($user, 'session-a', '127.0.0.1', 'Agent');

    expect(
        DeviceSession::query()
            ->where('session_id', 'session-a')
            ->value('last_activity'),
    )->toBeGreaterThan($first);
});

it('ends the person\'s expired devices on recording a device, and the rest on pruning, as expired', function (): void {
    Event::fake([DeviceSessionEnded::class]);

    Config::set('session.lifetime', '120');

    $user = User::factory()->create();

    $expired = DeviceSession::factory()
        ->for($user)
        ->create(['last_activity' => Date::now()
            ->subHours(3)
            ->getTimestamp()]);

    $otherExpired = DeviceSession::factory()->create(['last_activity' => Date::now()
        ->subHours(3)
        ->getTimestamp()]);

    App::make(DeviceSessionService::class)->touch($user, 'fresh-session', '127.0.0.1', 'Agent');

    expect(
        DeviceSession::query()
            ->whereKey($expired->getKey())
            ->exists(),
    )
        ->toBeFalse()
        ->and(App::make(DeviceSessionService::class)->prune())
        ->toBe(1)
        ->and(
            DeviceSession::query()
                ->whereKey($otherExpired->getKey())
                ->exists(),
        )
        ->toBeFalse();

    Event::assertDispatchedTimes(DeviceSessionEnded::class, 2);

    Event::assertDispatched(DeviceSessionEnded::class, fn (DeviceSessionEnded $event): bool => $event->reason === DeviceSessionEndReason::Expired);
});

it('ends this device as signed out on signing out here', function (): void {
    Event::fake([DeviceSessionEnded::class]);

    $user = User::factory()->create();

    DeviceSession::factory()
        ->for($user)
        ->create(['session_id' => 'this-session']);

    App::make(DeviceSessionService::class)->release($user, 'this-session');

    Event::assertDispatched(DeviceSessionEnded::class, fn (DeviceSessionEnded $event): bool => $event->reason === DeviceSessionEndReason::SignedOut);
});

it('gives a second sign-in in the same session a device of its own when the default guard is the configured one', function (): void {
    $user = User::factory()->create();

    $request = Illuminate\Http\Request::create('/account');

    $request->setLaravelSession(Session::driver());

    Session::start();

    Auth::login($user);

    $middleware = App::make(TrackDeviceSession::class);

    $middleware->handle($request, fn (): Response => new Response('ok'));

    $middleware->handle($request, function () use ($user): Response {
        Auth::login($user);

        return new Response('signed in again');
    });

    $middleware->handle($request, fn (): Response => new Response('ok'));

    expect(DeviceSession::query()->count())
        ->toBe(2)
        ->and(Session::has('haztakki-auth.device_session'))
        ->toBeFalse();
});
