<?php

declare(strict_types=1);

namespace Haztakki\Auth\Sms\Transport;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Contracts\SmsTransport;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use Throwable;

class FortySixElksTransport implements SmsTransport
{
    public function send(string $to, string $message): void
    {
        $response = $this->post($this->request(), [
            'from' => $this->sender(),
            'to' => $to,
            'message' => $message,
        ]);

        if (! $response->successful()) {
            throw new RuntimeException('The SMS could not be sent.');
        }
    }

    /**
     * @param  array{from: string, to: string, message: string}  $payload
     */
    protected function post(PendingRequest $request, array $payload): Response
    {
        try {
            return $request->post($this->url(), $payload);
        } catch (Throwable $exception) {
            throw new RuntimeException('The SMS could not be sent.', previous: $exception);
        }
    }

    protected function url(): string
    {
        return AuthConfig::string('sms.46elks.url');
    }

    protected function request(): PendingRequest
    {
        return Http::withBasicAuth($this->required('username'), $this->required('password'))
            ->asForm()
            ->timeout(AuthConfig::integer('sms.46elks.timeout'));
    }

    protected function required(string $key): string
    {
        $value = AuthConfig::nullableString('sms.46elks.' . $key);

        if ($value === null) {
            throw new RuntimeException('46elks is not configured.');
        }

        return $value;
    }

    protected function sender(): string
    {
        return AuthConfig::nullableString('sms.46elks.from') ?? Config::string('app.name');
    }
}
