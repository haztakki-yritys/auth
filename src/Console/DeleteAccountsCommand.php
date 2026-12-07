<?php

declare(strict_types=1);

namespace Haztakki\Auth\Console;

use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Services\AccountDeletionService;
use Illuminate\Console\Command;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'haztakki:auth:delete-accounts', description: 'Delete accounts whose deletion grace period has ended.')]
class DeleteAccountsCommand extends Command
{
    public function handle(AccountDeletionService $accountDeletionService): int
    {
        if (! Feature::AccountDeletion->isEnabled()) {
            $this->components->warn('The account_deletion feature is switched off, so no accounts were deleted.');

            return self::SUCCESS;
        }

        $deleted = $accountDeletionService->deleteDue();

        $this->components->info(sprintf('Deleted %d %s.', $deleted, $deleted === 1 ? 'account' : 'accounts'));

        return self::SUCCESS;
    }
}
