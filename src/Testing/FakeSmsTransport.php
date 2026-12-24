<?php

declare(strict_types=1);

namespace Haztakki\Auth\Testing;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Contracts\SmsTransport;
use PHPUnit\Framework\Assert;

class FakeSmsTransport implements SmsTransport
{
    /**
     * @var list<array{to: string, message: string}>
     */
    public array $sent = [];

    public function send(string $to, string $message): void
    {
        $this->sent[] = [
            'to' => $to,
            'message' => $message,
        ];
    }

    public function lastMessage(?string $to = null): string
    {
        $messages = $to === null ? $this->sent : array_values(array_filter($this->sent, fn (array $message): bool => $message['to'] === $to));

        Assert::assertNotEmpty($messages, $to === null ? 'No SMS messages were sent.' : "No SMS messages were sent to [{$to}].");

        return array_last($messages)['message'];
    }

    public function lastCode(?string $to = null): string
    {
        $message = $this->lastMessage($to);

        $digits = AuthConfiguration::integer('one_time_codes.digits');

        preg_match_all('/(?<!\d)\d{'.$digits.'}(?!\d)/', $message, $matches);

        Assert::assertCount(1, $matches[0], "The last SMS message has no single {$digits}-digit code: [{$message}].");

        return $matches[0][0];
    }

    public function assertSentTo(string $to): void
    {
        Assert::assertContains($to, array_column($this->sent, 'to'), "No SMS messages were sent to [{$to}].");
    }

    public function assertNothingSent(): void
    {
        Assert::assertSame([], $this->sent, 'SMS messages were sent unexpectedly.');
    }
}
