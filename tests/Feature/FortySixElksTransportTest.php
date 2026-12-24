<?php

declare(strict_types=1);

use Haztakki\Auth\Sms\Transport\FortySixElksTransport;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Http;

beforeEach(function (): void {
    Http::fake();

    Config::set([
        'app.name' => 'Example',
        'haztakki-auth.sms.46elks.username' => 'u123',
        'haztakki-auth.sms.46elks.password' => 'secret',
    ]);
});

it('sends an SMS from the configured sender', function (array $configuration, string $sender): void {
    Config::set($configuration);

    (new FortySixElksTransport)->send('+358401234567', 'Your code is 123456');

    Http::assertSent(fn (Request $request): bool => $request['from'] === $sender
        && $request['to'] === '+358401234567'
        && $request['message'] === 'Your code is 123456');
})
    ->with([
        'the shared sender' => [['haztakki-auth.sms.sender' => 'MyApp'], 'MyApp'],
        'the app name' => [['haztakki-auth.sms.sender' => null], 'Example'],
    ]);

it('never sends an SMS without credentials', function (): void {
    Config::set('haztakki-auth.sms.46elks.password', null);

    (new FortySixElksTransport)->send('+358401234567', 'Your code is 123456');
})
    ->throws(RuntimeException::class, '46elks is not configured.');
