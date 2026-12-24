<?php

declare(strict_types=1);

use Haztakki\Auth\Events\TokenAddressBlocked;
use Haztakki\Auth\Models\SecurityEvent;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;

beforeEach(function (): void {
    Route::middleware('auth:token')
        ->get('/api/me', fn (): array => ['ok' => true]);

    Config::set('haztakki-auth.throttle.limiters.tokens.max_attempts', 3);
});

function badTokenLogToken(): string
{
    return 'hzt_'.str_repeat('b', 49);
}

it('logs an address once, when its block starts', function (): void {
    Event::fake([TokenAddressBlocked::class]);

    Log::spy();

    foreach (range(1, 2) as $attempt) {
        callWithToken('GET', '/api/me', badTokenLogToken(), null)->assertUnauthorized();
    }

    Event::assertNotDispatched(TokenAddressBlocked::class);

    Log::shouldNotHaveReceived('warning');

    callWithToken('GET', '/api/me', badTokenLogToken(), null)->assertUnauthorized();

    foreach (range(1, 5) as $attempt) {
        callWithToken('GET', '/api/me', badTokenLogToken(), null)->assertTooManyRequests();
    }

    Event::assertDispatchedTimes(TokenAddressBlocked::class, 1);

    Event::assertDispatched(TokenAddressBlocked::class, fn (TokenAddressBlocked $event): bool => $event->address === '127.0.0.1' && $event->seconds > 0);

    Log::shouldHaveReceived('warning')
        ->once()
        ->withArgs(fn (string $message, array $context): bool => $context['address'] === '127.0.0.1'
            && ! str_contains($message.json_encode($context), badTokenLogToken()));
});

it('logs an address again once its block has ended', function (): void {
    Event::fake([TokenAddressBlocked::class]);

    foreach (range(1, 3) as $attempt) {
        callWithToken('GET', '/api/me', badTokenLogToken(), null);
    }

    Date::setTestNow(Date::now()->addMinutes(2));

    foreach (range(1, 3) as $attempt) {
        callWithToken('GET', '/api/me', badTokenLogToken(), null);
    }

    Event::assertDispatchedTimes(TokenAddressBlocked::class, 2);
});

it('never counts good tokens towards a block', function (): void {
    Event::fake([TokenAddressBlocked::class]);

    $key = new DpopKey;

    $issued = issueToken(User::factory()->create(), $key);

    foreach (range(1, 6) as $attempt) {
        callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();
    }

    Event::assertNotDispatched(TokenAddressBlocked::class);
});

it('logs a bound token used without its key for its owner, once an hour', function (): void {
    Config::set('haztakki-auth.throttle.limiters.tokens.max_attempts', 100);

    $user = User::factory()->create();

    $key = new DpopKey;

    $issued = issueToken($user, $key);

    callWithToken('GET', '/api/me', $issued->token, new DpopKey)->assertUnauthorized();

    callWithToken('GET', '/api/me', $issued->token, null)->assertUnauthorized();

    $entries = SecurityEvent::query()
        ->where('type', 'device_token_proof_failed')
        ->get();

    expect($entries)
        ->toHaveCount(1)
        ->and($entries->first()->user_id)
        ->toBe($user->getKey())
        ->and($entries->first()->details)
        ->toMatchArray([
            'device' => $issued->device->identifier(),
            'client_name' => 'Notes for Android',
            'reason' => 'wrong_key',
        ])
        ->and(json_encode($entries->first()->details))
        ->not->toContain($issued->token);

    Date::setTestNow(Date::now()->addMinutes(61));

    callWithToken('GET', '/api/me', $issued->token, null)->assertUnauthorized();

    $details = SecurityEvent::query()
        ->where('type', 'device_token_proof_failed')
        ->pluck('details')
        ->last();

    expect($details)->toMatchArray(['reason' => 'proof_missing']);

    callWithToken('GET', '/api/me', $issued->token, $key)->assertOk();

    $count = SecurityEvent::query()
        ->where('type', 'device_token_proof_failed')
        ->count();

    expect($count)->toBe(2);
});

it('logs nothing for anyone for an unbound token or a token that does not exist', function (): void {
    Config::set('haztakki-auth.tokens.dpop', 'optional');

    $user = User::factory()->create();

    $issued = issueToken($user);

    callWithToken('GET', '/api/me', $issued->token, new DpopKey)->assertUnauthorized();

    callWithToken('GET', '/api/me', badTokenLogToken(), new DpopKey)->assertUnauthorized();

    $this->assertSecurityNotLogged($user, 'device_token_proof_failed');
});

it('tells the owner nothing of an expired token used without its key', function (): void {
    Config::set('haztakki-auth.throttle.limiters.tokens.max_attempts', 100);

    $user = User::factory()->create();

    $issued = issueToken($user, new DpopKey);

    Date::setTestNow(Date::now()->addDays(91));

    callWithToken('GET', '/api/me', $issued->token, new DpopKey)->assertUnauthorized();

    $count = SecurityEvent::query()
        ->where('type', 'device_token_proof_failed')
        ->count();

    expect($count)->toBe(0);
});
