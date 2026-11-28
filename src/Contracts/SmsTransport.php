<?php

declare(strict_types=1);

namespace Haztakki\Auth\Contracts;

interface SmsTransport
{
    public function send(string $to, string $message): void;
}
