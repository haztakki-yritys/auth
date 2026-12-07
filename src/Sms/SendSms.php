<?php

declare(strict_types=1);

namespace Haztakki\Auth\Sms;

use Haztakki\Auth\Concerns\RetriesWithConfiguredBackoff;
use Haztakki\Auth\Contracts\SmsTransport;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueueAfterCommit;
use Illuminate\Foundation\Bus\Dispatchable;

class SendSms implements ShouldBeEncrypted, ShouldQueueAfterCommit
{
    use Dispatchable;
    use Queueable;
    use RetriesWithConfiguredBackoff;

    public function __construct(
        public string $to,
        public string $message,
    ) {}

    public function handle(SmsTransport $smsTransport): void
    {
        $smsTransport->send($this->to, $this->message);
    }
}
