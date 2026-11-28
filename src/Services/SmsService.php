<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\Contracts\SmsTransport;

class SmsService
{
    public function __construct(protected SmsTransport $smsTransport) {}

    public function send(string $to, string $message): void
    {
        $this->smsTransport->send($to, $message);
    }
}
