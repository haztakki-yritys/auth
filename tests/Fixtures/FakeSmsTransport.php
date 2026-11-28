<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures;

use Haztakki\Auth\Contracts\SmsTransport;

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

    public function lastCode(): string
    {
        return (string) preg_replace('/\D/', '', $this->sent[array_key_last($this->sent)]['message']);
    }
}
