<?php

declare(strict_types=1);

use Haztakki\Auth\Notifications\AccountReclaimed;
use Haztakki\Auth\Notifications\ConfirmEmailChange;
use Haztakki\Auth\Notifications\EmailChanged;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Tests\Fixtures\LocalisedUser;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;

beforeEach(function (): void {
    Notification::fake();

    Config::set('haztakki-auth.models.user', LocalisedUser::class);

    Config::set('auth.providers.users.model', LocalisedUser::class);

    LocalisedUser::$locale = 'fi';
});

afterEach(function (): void {
    LocalisedUser::$locale = null;
});

function assertAddressEmailedIn(string $notification, string $locale): void
{
    Notification::assertSentTo(new AnonymousNotifiable, $notification, fn (object $sent): bool => $sent->locale === $locale);
}

it('emails an address that isn\'t the account\'s own in the account\'s language', function (): void {
    $user = LocalisedUser::query()->findOrFail(User::factory()->create(['email' => 'old@example.com'])->getKey());

    // Reclaiming also cancels a deletion, whose email must not take the language with it.
    updateColumns($user, ['deletion_scheduled_at' => Date::now()->addDay()]);

    $profileService = App::make(ProfileService::class);

    $profileService->startEmailChange($user, 'new@example.com');

    assertAddressEmailedIn(ConfirmEmailChange::class, 'fi');

    $profileService->confirmEmailChange($user, 'new@example.com');

    assertAddressEmailedIn(EmailChanged::class, 'fi');

    $profileService->reclaimAccount($user, 'old@example.com');

    assertAddressEmailedIn(AccountReclaimed::class, 'fi');
});

it('never sends a change started for someone else in the administrator\'s language', function (): void {
    LocalisedUser::$locale = null;

    App::setLocale('sv');

    $user = LocalisedUser::query()->findOrFail(User::factory()->create()->getKey());

    App::make(ProfileService::class)->startEmailChange($user, 'new@example.com');

    assertAddressEmailedIn(ConfirmEmailChange::class, 'en');

    // The person asking again themselves gets the language they're reading in.
    App::make(ProfileService::class)->resendEmailChangeConfirmation($user);

    assertAddressEmailedIn(ConfirmEmailChange::class, 'sv');
});
