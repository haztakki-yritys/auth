<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Events\AccountDeleted;
use Haztakki\Auth\Events\AccountDeleting;
use Haztakki\Auth\Events\DeviceSessionEnded;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Notifications\AccountDeletionCancelled;
use Haztakki\Auth\Notifications\AccountDeletionScheduled;
use Haztakki\Auth\Services\AccountDeletionService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;

beforeEach(function (): void {
    Date::setTestNow(Date::now()->startOfSecond());

    Notification::fake();
});

it('deletes an account only once its grace period ends', function (): void {
    Event::fake([AccountDeleting::class, AccountDeleted::class]);

    $user = User::factory()
        ->create();

    $user->scheduleDeletion();

    expect($user->isScheduledForDeletion())
        ->toBeTrue()
        ->and($user->deletion_scheduled_at?->toDateString())
        ->toBe(
            Date::now()
                ->addDays(14)
                ->toDateString(),
        );

    Notification::assertSentTo($user, AccountDeletionScheduled::class);

    $this->assertSecurityLogged($user, 'account_deletion_scheduled');

    Date::setTestNow(Date::now()->addDays(13));

    $this->artisan('haztakki:auth:delete-accounts')->expectsOutputToContain('Deleted 0 accounts.');

    expect(
        User::query()
            ->whereKey($user->getKey())
            ->exists(),
    )->toBeTrue();

    Date::setTestNow(Date::now()->addDays(2));

    $this->artisan('haztakki:auth:delete-accounts')->expectsOutputToContain('Deleted 1 account.');

    expect(
        User::query()
            ->whereKey($user->getKey())
            ->exists(),
    )->toBeFalse();

    Event::assertDispatched(AccountDeleting::class);

    Event::assertDispatched(AccountDeleted::class, fn (AccountDeleted $event): bool => $event->email === $user->email);
});

it('cancels a scheduled deletion', function (): void {
    $user = User::factory()
        ->create();

    $user->scheduleDeletion();

    $user->cancelDeletion();

    expect($user->isScheduledForDeletion())->toBeFalse();

    Notification::assertSentTo($user, AccountDeletionCancelled::class);

    Date::setTestNow(Date::now()->addDays(30));

    $this->artisan('haztakki:auth:delete-accounts');

    expect(
        User::query()
            ->whereKey($user->getKey())
            ->exists(),
    )->toBeTrue();
});

it('keeps the first date when asked twice', function (): void {
    $user = User::factory()
        ->create();

    $user->scheduleDeletion();

    $first = $user->deletion_scheduled_at;

    Date::setTestNow(Date::now()->addDays(5));

    $user->scheduleDeletion();

    expect($user->deletion_scheduled_at?->equalTo($first))->toBeTrue();

    Notification::assertSentToTimes($user, AccountDeletionScheduled::class, 1);
});

it('deletes every due account, however many there are', function (): void {
    Date::setTestNow('2026-01-01');

    $rows = array_map(fn (int $number): array => [
        'name' => 'User '.$number,
        'email' => "user{$number}@example.com",
        'password' => 'x',
        'deletion_scheduled_at' => '2025-12-01 00:00:00',
    ], range(1, 1100));

    foreach (array_chunk($rows, 500) as $chunk) {
        DB::table('users')->insert($chunk);
    }

    $this->artisan('haztakki:auth:delete-accounts')->expectsOutputToContain('Deleted 1100 accounts.');
});

it('deletes no account while the feature is off', function (): void {
    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    Config::set('haztakki-auth.features.account_deletion', false);

    expect(App::make(AccountDeletionService::class)->deleteDue())
        ->toBe(0)
        ->and($user->fresh())
        ->not->toBeNull();
});

it('ends an account\'s device sessions with an event for each when deleting it', function (): void {
    Event::fake([DeviceSessionEnded::class]);

    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    DeviceSession::factory()
        ->for($user)
        ->count(2)
        ->create();

    App::make(AccountDeletionService::class)->deleteDue();

    Event::assertDispatchedTimes(DeviceSessionEnded::class, 2);

    Event::assertDispatched(DeviceSessionEnded::class, fn (DeviceSessionEnded $event): bool => $event->reason === DeviceSessionEndReason::AccountDeleted);
});

it('keeps the sessions when deleting the account fails', function (): void {
    Event::fake([DeviceSessionEnded::class]);

    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    DeviceSession::factory()
        ->for($user)
        ->create();

    User::deleting(fn (): bool => false);

    App::make(AccountDeletionService::class)->deleteDue();

    expect(
        DeviceSession::query()
            ->where('user_id', $user->getKey())
            ->exists(),
    )->toBeTrue();

    Event::assertNotDispatched(DeviceSessionEnded::class);
});

it('keeps an account whose deletion is cancelled while the command runs', function (): void {
    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    $cancelled = false;

    User::retrieved(function (User $due) use (&$cancelled): void {
        if (! $cancelled) {
            $cancelled = true;

            $due->newQuery()
                ->whereKey($due->getKey())
                ->update(['deletion_scheduled_at' => null]);
        }
    });

    Event::fake([AccountDeleting::class]);

    expect(App::make(AccountDeletionService::class)->deleteDue())
        ->toBe(0)
        ->and($user->fresh())
        ->not->toBeNull();

    Event::assertNotDispatched(AccountDeleting::class);
});

it('says whether there was a deletion to cancel', function (): void {
    Notification::fake();

    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->addDay()]);

    expect($user->cancelDeletion())
        ->toBeTrue()
        ->and($user->fresh()?->cancelDeletion())
        ->toBeFalse();
});

it('still deletes the others when one account fails to delete', function (): void {
    $failing = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    $next = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    Event::listen(AccountDeleting::class, function (AccountDeleting $event) use ($failing): void {
        if ($event->user->is($failing)) {
            throw new RuntimeException('Storage is down');
        }
    });

    expect(App::make(AccountDeletionService::class)->deleteDue())
        ->toBe(1)
        ->and($failing->fresh())
        ->not->toBeNull()
        ->and($next->fresh())
        ->toBeNull();
});

it('rolls back what listeners change when the model refuses to be deleted', function (): void {
    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay(), 'name' => 'Kept']);

    Event::listen(AccountDeleting::class, fn (AccountDeleting $event): bool => $event->user->update(['name' => 'Tidied']));

    User::deleting(fn (): bool => false);

    expect(App::make(AccountDeletionService::class)->deleteDue())
        ->toBe(0)
        ->and($user->fresh()?->name)
        ->toBe('Kept');
});

it('counts an account as deleted even when tidying up after it fails', function (): void {
    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    Event::listen(AccountDeleted::class, fn (): never => throw new RuntimeException('Webhook is down'));

    expect(App::make(AccountDeletionService::class)->deleteDue())
        ->toBe(1)
        ->and($user->fresh())
        ->toBeNull();
});
