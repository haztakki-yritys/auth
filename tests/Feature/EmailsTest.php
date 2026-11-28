<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\PhoneChange;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Enums\UnrecognisedSignInReason;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Notifications\PhoneChanged;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Support\DeviceName;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;

test('a sign-in alert names the device, the country with its flag, and the time zone', function () {
    $html = (string) (new UnrecognisedSignIn(
        UnrecognisedSignInReason::Location,
        Date::parse('2026-11-28 09:41', 'UTC'),
        '198.51.100.23',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15',
        'EE',
    ))->toMail(User::factory()->create())->render();

    expect($html)
        ->toContain('from a new country')
        ->toContain('Safari on macOS')
        ->toContain('🇪🇪 Estonia')
        ->toContain('Sat 28 Nov 2026, 09:41 UTC')
        ->not->toContain('Mozilla/5.0');
});

test('a phone email shows only the last four digits', function () {
    $html = (string) (new PhoneChanged(PhoneChange::Added, '+358401234567'))->toMail(User::factory()->create())->render();

    expect($html)
        ->toContain('•••• 4567')
        ->not->toContain('+358401234567');
});

test('the password email says other devices were signed out only when it is true', function (bool $deviceSessions) {
    Config::set('haztakki-auth.features.device_sessions', $deviceSessions);

    $html = (string) (new PasswordChanged(SignOutReason::PasswordChanged))->toMail(User::factory()->create())->render();

    expect(str_contains($html, 'Your other devices were signed out.'))->toBe($deviceSessions);
})
    ->with([
        'with device sessions' => true,
        'without device sessions' => false,
    ]);

test('a user agent reads as a browser and system', function (?string $userAgent, string $name) {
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
