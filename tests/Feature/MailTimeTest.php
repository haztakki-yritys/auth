<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\UnrecognisedSignInReason;
use Haztakki\Auth\Notifications\AccountDeletionScheduled;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Support\MailTime;
use Haztakki\Auth\Tests\Fixtures\LocalisedUser;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Notifications\ChannelManager;
use Illuminate\Notifications\SendQueuedNotifications;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Queue;

beforeEach(function (): void {
    Config::set('haztakki-auth.models.user', LocalisedUser::class);

    Config::set('auth.providers.users.model', LocalisedUser::class);

    Config::set('mail.default', 'array');

    LocalisedUser::$locale = null;

    LocalisedUser::$timezone = null;
});

function sendFromTheQueue(LocalisedUser $user, object $notification, string $workerLocale = 'en'): string
{
    Queue::fake();

    $user->notify($notification);

    $job = null;

    Queue::assertPushed(SendQueuedNotifications::class, function (SendQueuedNotifications $pushed) use (&$job): bool {
        $job = $pushed;

        return true;
    });

    App::setLocale($workerLocale);

    $job->handle(App::make(ChannelManager::class));

    $email = Mail::mailer('array')
        ->getSymfonyTransport()
        ->messages()
        ->last()
        ->getOriginalMessage();

    return $email->getHtmlBody().$email->getTextBody();
}

function localisedUser(): LocalisedUser
{
    $user = User::factory()->create();

    return LocalisedUser::query()->findOrFail($user->getKey());
}

function signInAlert(): UnrecognisedSignIn
{
    return new UnrecognisedSignIn(UnrecognisedSignInReason::Device, Date::parse('2026-12-24 14:30', 'UTC'), '198.51.100.23', null, null);
}

it('writes a time in the recipient’s language from the queue, not the worker’s', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/Helsinki');

    LocalisedUser::$locale = 'fi';

    App::setLocale('sv');

    $email = sendFromTheQueue(localisedUser(), signInAlert(), workerLocale: 'en');

    expect($email)
        ->toContain('24. joulukuuta 2026 16.30 EET')
        ->not->toContain('December');
});

it('writes a date in the recipient’s language from the queue', function (): void {
    LocalisedUser::$locale = 'fi';

    $email = sendFromTheQueue(localisedUser(), new AccountDeletionScheduled(Date::parse('2027-01-23 10:00', 'UTC')));

    expect($email)
        ->toContain('lauantai 23. tammikuuta 2027')
        ->not->toContain('January');
});

it('writes a time in British English for en_GB', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/London');

    LocalisedUser::$locale = 'en_GB';

    $email = sendFromTheQueue(localisedUser(), signInAlert(), workerLocale: 'fi');

    expect($email)->toContain('Thursday, 24 December 2026 14:30 GMT');
});

it('writes a time in English for en', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/Helsinki');

    LocalisedUser::$locale = 'en';

    $email = sendFromTheQueue(localisedUser(), signInAlert(), workerLocale: 'fi');

    expect($email)->toContain('Thursday, December 24, 2026 4:30 PM EET');
});

it('writes a time in the locale the notification was given', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/Helsinki');

    $email = sendFromTheQueue(localisedUser(), signInAlert()->locale('fi'));

    expect($email)->toContain('24. joulukuuta 2026 16.30 EET');
});

it('writes a time in the application’s language when the recipient has none', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/Helsinki');

    App::setLocale('sv');

    $email = sendFromTheQueue(localisedUser(), signInAlert(), workerLocale: 'fi');

    expect($email)->toContain('24. joulukuuta 2026 16.30 EET');
});

it('writes a time in English for a locale Carbon doesn’t know', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/Helsinki');

    LocalisedUser::$locale = 'xx';

    $email = sendFromTheQueue(localisedUser(), signInAlert());

    expect($email)->toContain('Thursday, December 24, 2026 4:30 PM EET');
});

it('writes times and dates in the configured formats', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/Helsinki');

    Config::set('haztakki-auth.mail.time_format', 'dddd D MMMM, HH:mm z');

    Config::set('haztakki-auth.mail.date_format', 'D MMMM YYYY');

    LocalisedUser::$locale = 'fi';

    $user = localisedUser();

    expect(sendFromTheQueue($user, signInAlert()))
        ->toContain('torstai 24 joulukuu, 16:30 EET')
        ->and(sendFromTheQueue($user, new AccountDeletionScheduled(Date::parse('2027-01-23 10:00', 'UTC'))))
        ->toContain('23 tammikuu 2027');
});

it('shows a time in the recipient’s own time zone before the configured one', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/Helsinki');

    LocalisedUser::$locale = 'en_GB';

    LocalisedUser::$timezone = 'Europe/London';

    expect(sendFromTheQueue(localisedUser(), signInAlert()))->toContain('Thursday, 24 December 2026 14:30 GMT');
});

it('shows a date in the recipient’s own time zone', function (): void {
    LocalisedUser::$locale = 'en_GB';

    LocalisedUser::$timezone = 'Pacific/Auckland';

    $email = sendFromTheQueue(localisedUser(), new AccountDeletionScheduled(Date::parse('2027-01-23 23:30', 'UTC')));

    expect($email)->toContain('24 January 2027');
});

it('shows a time in the configured time zone when the recipient’s isn’t one PHP knows', function (string $timezone): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/Helsinki');

    LocalisedUser::$locale = 'en_GB';

    LocalisedUser::$timezone = $timezone;

    expect(sendFromTheQueue(localisedUser(), signInAlert()))->toContain('Thursday, 24 December 2026 16:30 EET');
})
    ->with(['Mars/Olympus', '']);

it('shows a time outside an email in the person’s own time zone', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/Helsinki');

    LocalisedUser::$timezone = 'America/New_York';

    App::setLocale('en');

    expect(MailTime::format(Date::parse('2026-12-24 14:30', 'UTC'), localisedUser()))->toBe('Thursday, December 24, 2026 9:30 AM EST');
});
