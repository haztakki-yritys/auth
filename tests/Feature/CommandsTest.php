<?php

declare(strict_types=1);

use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;

test('prune removes what the package no longer needs', function () {
    $user = User::factory()
        ->create();

    OneTimeCode::query()->create([
        'user_id' => $user->getKey(),
        'purpose' => 'sms_sign_in',
        'phone' => '+358401234567',
        'code_hash' => 'x',
        'attempts' => 0,
        'expires_at' => Date::now()->subDays(2),
    ]);

    DeviceSession::factory()
        ->for($user)
        ->create([
            'last_activity' => Date::now()
                ->subDay()
                ->getTimestamp(),
        ]);

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $this->artisan('haztakki:auth:prune')
        ->expectsOutputToContain('1 one-time code pruned.')
        ->expectsOutputToContain('1 device session pruned.')
        ->expectsOutputToContain('0 recognised devices pruned.')
        ->expectsOutputToContain('0 security log entries pruned.')
        ->expectsOutputToContain('0 reclaimable addresses pruned.')
        ->assertSuccessful();

    expect(
        DeviceSession::query()
            ->sole()
            ->is($current),
    )->toBeTrue();
});

test('delete-accounts says when the feature is off and deletes nothing', function () {
    Config::set('haztakki-auth.features.account_deletion', false);

    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    $this->artisan('haztakki:auth:delete-accounts')
        ->expectsOutputToContain('account_deletion feature is switched off')
        ->assertSuccessful();

    expect($user->fresh())->not->toBeNull();
});
