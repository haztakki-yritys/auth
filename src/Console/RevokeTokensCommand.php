<?php

declare(strict_types=1);

namespace Haztakki\Auth\Console;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\DeviceTokenService;
use Illuminate\Console\Attributes\Description;
use Illuminate\Console\Attributes\Signature;
use Illuminate\Console\Command;

#[Signature('haztakki:auth:revoke-tokens
    {user? : The user\'s identifier. Leave out to revoke every user\'s tokens}
    {--force : Revoke every user\'s tokens without asking}')]
#[Description('Sign out every application of one user, or of everyone, leaving browser sessions alone.')]
class RevokeTokensCommand extends Command
{
    public function handle(DeviceTokenService $deviceTokenService): int
    {
        $identifier = $this->argument('user');

        $user = null;

        if (is_string($identifier) && $identifier !== '') {
            $user = AuthConfiguration::userModel()::findByIdentifier($identifier);

            if (! $user instanceof User) {
                $this->components->error(sprintf('No user has the identifier [%s].', $identifier));

                return self::FAILURE;
            }
        } elseif (! $this->option('force') && ! $this->components->confirm('Sign out every application of every user?')) {
            return self::FAILURE;
        }

        $revoked = $deviceTokenService->revokeAll($user);

        $this->components->info(sprintf('Revoked %d %s.', $revoked, $revoked === 1 ? 'token' : 'tokens'));

        return self::SUCCESS;
    }
}
