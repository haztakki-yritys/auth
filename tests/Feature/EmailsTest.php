<?php

declare(strict_types=1);

use Haztakki\Auth\AuthServiceProvider;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\PhoneChange;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Enums\UnrecognisedSignInReason;
use Haztakki\Auth\Notifications\ConfirmEmailChange;
use Haztakki\Auth\Notifications\EmailChanged;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Notifications\PhoneChanged;
use Haztakki\Auth\Notifications\QueuedResetPassword;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Support\DeviceName;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;

it('names the device, the country with its flag, and the time zone in a sign-in alert', function (): void {
    $html = (string) (new UnrecognisedSignIn(
        UnrecognisedSignInReason::Location,
        Date::parse('2026-11-28 09:41', 'UTC'),
        '198.51.100.23',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15',
        'EE',
    ))
        ->toMail(User::factory()->create())
        ->render();

    expect($html)
        ->toContain('from a new country')
        ->toContain('Safari on macOS')
        ->toContain('🇪🇪 Estonia')
        ->toContain('Saturday, November 28, 2026 9:41 AM UTC')
        ->not->toContain('Mozilla/5.0');
});

it('shows the time in the configured mail time zone in a sign-in alert', function (): void {
    Config::set('haztakki-auth.mail.timezone', 'Europe/London');

    $html = (string) (new UnrecognisedSignIn(
        UnrecognisedSignInReason::Device,
        Date::parse('2026-07-15 12:07', 'UTC'),
        '198.51.100.23',
        null,
        null,
    ))
        ->toMail(User::factory()->create())
        ->render();

    expect($html)->toContain('Wednesday, July 15, 2026 1:07 PM BST');
});

it('falls back to the application time zone in a sign-in alert', function (): void {
    Config::set('app.timezone', 'Europe/Helsinki');

    $html = (string) (new UnrecognisedSignIn(
        UnrecognisedSignInReason::Device,
        Date::parse('2026-12-02 12:07', 'UTC'),
        '198.51.100.23',
        null,
        null,
    ))
        ->toMail(User::factory()->create())
        ->render();

    expect($html)->toContain('Wednesday, December 2, 2026 2:07 PM EET');
});

it('shows only the last four digits in a phone email', function (): void {
    $html = (string) (new PhoneChanged(PhoneChange::Added, '+358401234567'))
        ->toMail(User::factory()->create())
        ->render();

    expect($html)
        ->toContain('•••• 4567')
        ->not->toContain('+358401234567');
});

it('says other devices were signed out in the password email only when it is true', function (bool $deviceSessions): void {
    Config::set('haztakki-auth.features.device_sessions', $deviceSessions);

    $html = (string) (new PasswordChanged(SignOutReason::PasswordChanged))
        ->toMail(User::factory()->create())
        ->render();

    expect(str_contains($html, 'Your other devices were signed out.'))->toBe($deviceSessions);
})
    ->with([
        'with device sessions' => true,
        'without device sessions' => false,
    ]);

it('reads a user agent as a browser and system', function (?string $userAgent, string $name): void {
    expect(DeviceName::fromUserAgent($userAgent))->toBe($name);
})
    ->with([
        'Safari on a Mac' => ['Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15', 'Safari on macOS'],
        'Chrome on Windows' => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', 'Chrome on Windows'],
        'Edge on Windows' => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0', 'Edge on Windows'],
        'Chrome on an iPhone' => ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1', 'Chrome on iPhone'],
        'Firefox on Android' => ['Mozilla/5.0 (Android 15; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0', 'Firefox on Android'],
        'nothing known' => ['curl/8.7.1', 'Unknown device'],
        'no user agent' => [null, 'Unknown device'],
    ]);

it('encrypts the reset email on the queue', function (): void {
    expect(new QueuedResetPassword('token'))->toBeInstanceOf(ShouldBeEncrypted::class);
});

it('says in the reclaim email how long its link lasts', function (int $minutes, string $text): void {
    Config::set('haztakki-auth.email_changes.reclaim_expiry_in_minutes', $minutes);

    $html = (string) (new EmailChanged('old@example.com', 'new@example.com', 'https://example.test/reclaim'))
        ->toMail(User::factory()->create())
        ->render();

    expect($html)->toContain($text);
})
    ->with([
        'days' => [60 * 24 * 7, 'expires in 7 days'],
        'hours' => [60 * 6, 'expires in 6 hours'],
        'minutes' => [90, 'expires in 90 minutes'],
    ]);

it('points verification links at Auth\'s route even when Laravel\'s email is kept', function (): void {
    Config::set('haztakki-auth.mail.customise_verify_email', false);

    VerifyEmail::$createUrlCallback = null;

    VerifyEmail::$toMailCallback = null;

    (function (): void {
        $this->configureAuthEmails();
    })->call(App::getProvider(AuthServiceProvider::class));

    $user = User::factory()
        ->unverified()
        ->create();

    $mail = (new VerifyEmail)->toMail($user);

    expect($mail->actionUrl)
        ->toContain('/email/verify/'.$user->identifier().'/')
        ->and(VerifyEmail::$toMailCallback)
        ->toBeNull();
});

it('says one day, not one days, in the reclaim email', function (): void {
    Config::set('haztakki-auth.email_changes.reclaim_expiry_in_minutes', 60 * 24);

    $html = (string) (new EmailChanged('old@example.com', 'new@example.com', 'https://example.test/reclaim'))
        ->toMail(User::factory()->create())
        ->render();

    expect($html)->toContain('expires in 1 day.');
});

it('keeps Laravel\'s own reset email when restyling is off', function (): void {
    Config::set('haztakki-auth.mail.customise_reset_password', false);

    ResetPassword::$toMailCallback = null;

    (function (): void {
        $this->configureAuthEmails();
    })->call(App::getProvider(AuthServiceProvider::class));

    expect(ResetPassword::$toMailCallback)->toBeNull();
});

it('words the expiry of every link email the same way', function (): void {
    Config::set('haztakki-auth.email_changes.expiry_in_minutes', 60 * 24);

    $user = User::factory()->create(['pending_email' => 'new@example.com']);

    $html = (string) (new ConfirmEmailChange('new@example.com', 'https://example.com/confirm'))
        ->toMail($user)
        ->render();

    expect($html)->toContain('expires in 1 day.');
});

it('gives every purpose sent by SMS a message with the code in it', function (OneTimeCodePurpose $purpose): void {
    expect($purpose->message(['code' => '123456']))->toContain('123456');
})
    ->with([
        OneTimeCodePurpose::SmsSignIn,
        OneTimeCodePurpose::VerifyPhone,
        OneTimeCodePurpose::RemovePhone,
    ]);
