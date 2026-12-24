<?php

declare(strict_types=1);

namespace Haztakki\Auth\Console;

use Haztakki\Auth\Enums\DpopMode;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Exceptions\TokenKeyException;
use Haztakki\Auth\Services\DeviceTokenService;
use Haztakki\Auth\Support\TokenKeys;
use Illuminate\Console\Attributes\Description;
use Illuminate\Console\Attributes\Signature;
use Illuminate\Console\Command;

#[Signature('haztakki:auth:token-key:status')]
#[Description('Check the application token key, and count the tokens still stored under a previous key.')]
class TokenKeyStatusCommand extends Command
{
    public function handle(DeviceTokenService $deviceTokenService): int
    {
        try {
            TokenKeys::current();
        } catch (TokenKeyException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        $this->components->twoColumnDetail('Current key', TokenKeys::id());

        $this->components->twoColumnDetail('Previous keys', (string) count(TokenKeys::previous()));

        $this->components->twoColumnDetail('DPoP', DpopMode::configured()->value);

        if (! Feature::DeviceSessions->isEnabled()) {
            return self::SUCCESS;
        }

        $status = $deviceTokenService->keyStatus();

        $this->components->twoColumnDetail('Tokens under the current key', (string) $status['current_count']);

        $this->components->twoColumnDetail('Tokens under an older key', (string) $status['other_count']);

        if ($status['other_count'] === 0 && TokenKeys::previous() !== []) {
            $this->components->info('No token uses a previous key, so HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS can be emptied.');
        }

        return self::SUCCESS;
    }
}
