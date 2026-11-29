<?php

declare(strict_types=1);

namespace Haztakki\Auth\Sms;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Services\SmsService;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueueAfterCommit;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\Attributes\Tries;

/**
 * Sends a text message from the queue, so the response never waits on the
 * SMS provider and its timing can't tell whether a number is registered.
 * It is encrypted, because the message may hold a one-time code.
 */
#[Tries(3)]
class SendSms implements ShouldBeEncrypted, ShouldQueueAfterCommit
{
    use Dispatchable;
    use Queueable;

    public function __construct(
        public string $to,
        public string $message,
    ) {}

    public function handle(SmsService $smsService): void
    {
        $smsService->send($this->to, $this->message);
    }

    /**
     * @return list<int>
     */
    public function backoff(): array
    {
        return array_values(array_map(intval(...), AuthConfig::array('mail.backoff')));
    }
}
