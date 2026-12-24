<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Notifications\Invitation;
use Haztakki\Auth\Notifications\SignInCode;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\TokenFailure;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Validation\ValidationException;

it('says second for a wait of one second', function (): void {
    Config::set('haztakki-auth.one_time_codes.resend_wait_in_seconds', 1);

    $this->fakeSms();

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    App::make(SignInService::class)->sendPhoneCode('+358401234567');
})
    ->throws(ValidationException::class, 'Please wait 1 second before asking for another code.');

it('gives counted copy a singular and a plural form', function (int $count, string $text): void {
    Config::set('haztakki-auth.one_time_codes.expiry_in_minutes', $count);

    Config::set('haztakki-auth.invitations.expiry_in_days', $count);

    $user = User::factory()->create();

    $code = (new SignInCode(OneTimeCodePurpose::EmailSignIn, '123456'))->toMail($user);

    $invitation = (new Invitation('https://example.test/invitation'))->toMail($user);

    expect($code->introLines)
        ->toContain("Your code is 123456. It lasts {$count} {$text}.")
        ->and($invitation->introLines)
        ->toContain('The link lasts '.$count.' '.($count === 1 ? 'day' : 'days').'.')
        ->and(TokenFailure::throttled($count)->message)
        ->toBe("Too many attempts. Please try again in {$count} ".($count === 1 ? 'second' : 'seconds').'.');
})
    ->with([
        'one' => [1, 'minute'],
        'several' => [10, 'minutes'],
    ]);
