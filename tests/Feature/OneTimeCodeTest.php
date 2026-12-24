<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Services\OneTimeCodeService;
use Haztakki\Auth\Sms\SendSms;
use Haztakki\Auth\Testing\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Queue;

it('never lets a code sent for one user be used or worn out by another', function (): void {
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);

    $owner = User::factory()
        ->create();

    $otherUser = User::factory()
        ->create();

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    $oneTimeCodeService->sendVerification($owner, '+358401234567');

    expect($oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::VerifyPhone, $sms->lastCode(), $otherUser))
        ->toBeNull()
        ->and(OneTimeCode::query()->sole()->attempts)
        ->toBe(0)
        ->and($oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::VerifyPhone, $sms->lastCode(), $owner))
        ->toBeInstanceOf(OneTimeCode::class);
});

it('refuses a code after the allowed number of tries, even the right one', function (): void {
    Config::set('haztakki-auth.one_time_codes.max_attempts', 2);

    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);

    $user = User::factory()
        ->create();

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    $oneTimeCodeService->sendVerification($user, '+358401234567');

    $oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::VerifyPhone, '000000', $user);

    $oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::VerifyPhone, '000001', $user);

    expect($oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::VerifyPhone, $sms->lastCode(), $user))
        ->toBeNull()
        ->and(OneTimeCode::query()->sole()->attempts)
        ->toBe(2);
});

it('accepts a code only once', function (): void {
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);

    $user = User::factory()
        ->create();

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    $oneTimeCodeService->sendVerification($user, '+358401234567');

    expect($oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::VerifyPhone, $sms->lastCode(), $user))
        ->toBeInstanceOf(OneTimeCode::class)
        ->and($oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::VerifyPhone, $sms->lastCode(), $user))
        ->toBeNull();
});

it('sends sign-in codes by SMS from the queue, encrypted', function (): void {
    Queue::fake();

    User::factory()
        ->withPhone()
        ->create();

    App::make(OneTimeCodeService::class)->sendSmsSignInCode('+358401234567');

    Queue::assertPushed(SendSms::class, fn (SendSms $job): bool => $job->to === '+358401234567' && $job instanceof ShouldBeEncrypted);
});
