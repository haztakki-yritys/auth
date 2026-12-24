<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\InvitationMethod;
use Haztakki\Auth\Notifications\Invitation;
use Haztakki\Auth\Services\InvitationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Testing\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\LocalisedUser;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;

beforeEach(function (): void {
    Config::set('haztakki-auth.models.user', LocalisedUser::class);

    Config::set('auth.providers.users.model', LocalisedUser::class);

    LocalisedUser::$locale = null;

    Lang::getLoader()->addPath(dirname(__DIR__).'/Fixtures/lang');

    Route::get('/invitation/{user}', fn (): string => 'accept')->name('invitation.accept');

    $this->sms = App::instance(SmsTransport::class, new FakeSmsTransport);
});

it('texts a sign-in code in the recipient\'s language', function (): void {
    LocalisedUser::$locale = 'sv';

    User::factory()
        ->withPhone()
        ->create();

    App::setLocale('fi');

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    expect($this->sms->lastMessage())->toStartWith('Din inloggningskod är ');
});

it('texts a sign-in code in the language it was asked in when the recipient has none', function (): void {
    User::factory()
        ->withPhone()
        ->create();

    App::setLocale('fi');

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    expect($this->sms->lastMessage())->toStartWith('Kirjautumiskoodisi on ');
});

it('texts an SMS invitation in the invitee\'s language, not the inviter\'s', function (): void {
    LocalisedUser::$locale = 'sv';

    App::setLocale('fi');

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '+358401234567'], via: InvitationMethod::Sms);

    expect($this->sms->lastMessage())->toStartWith('Du har bjudits in till ');
});

it('texts an SMS invitation to someone of unknown language in the application\'s', function (): void {
    App::setLocale('fi');

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com', 'phone' => '+358401234567'], via: InvitationMethod::Sms);

    expect($this->sms->lastMessage())->toStartWith('You’ve been invited to ');
});

it('emails an invitation to someone of unknown language in the application\'s language, not the inviter\'s', function (): void {
    Notification::fake();

    App::setLocale('fi');

    App::make(InvitationService::class)->invite(['name' => 'Ada', 'email' => 'ada@example.com']);

    Notification::assertSentTo(LocalisedUser::query()->sole(), Invitation::class, fn (Invitation $invitation): bool => $invitation->locale === 'en');
});
