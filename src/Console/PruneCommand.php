<?php

declare(strict_types=1);

namespace Haztakki\Auth\Console;

use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\OneTimeCodeService;
use Haztakki\Auth\Services\ReclaimableEmailService;
use Haztakki\Auth\Services\SecurityLogService;
use Haztakki\Auth\Services\SignInHistoryService;
use Illuminate\Console\Attributes\Description;
use Illuminate\Console\Attributes\Signature;
use Illuminate\Console\Command;
use Illuminate\Support\Str;

#[Signature('haztakki:auth:prune')]
#[Description('Remove expired one-time codes, ended device sessions and application tokens, old recognised devices, old security log entries, and expired reclaimable addresses.')]
class PruneCommand extends Command
{
    public function handle(OneTimeCodeService $oneTimeCodeService, DeviceSessionService $deviceSessionService, SignInHistoryService $signInHistoryService, SecurityLogService $securityLogService, ReclaimableEmailService $reclaimableEmailService): int
    {
        $this->reportRemoved($oneTimeCodeService->prune(), 'one-time code');

        $this->reportRemoved($deviceSessionService->prune(), 'device session');

        $this->reportRemoved($signInHistoryService->prune(), 'recognised device');

        $this->reportRemoved($securityLogService->prune(), 'security log entry');

        $this->reportRemoved($reclaimableEmailService->prune(), 'reclaimable address', 'reclaimable addresses');

        return self::SUCCESS;
    }

    protected function reportRemoved(int $count, string $singular, ?string $plural = null): void
    {
        $this->components->info(sprintf('%d %s pruned.', $count, $count === 1 ? $singular : ($plural ?? Str::plural($singular))));
    }
}
