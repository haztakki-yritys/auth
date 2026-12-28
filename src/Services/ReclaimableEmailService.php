<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\ReclaimableEmail;
use Haztakki\Auth\Models\User;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Date;

/**
 * @internal
 */
class ReclaimableEmailService
{
    public function hold(User $user, string $email): CarbonInterface
    {
        $expiresAt = Date::now()
            ->startOfSecond()
            ->addMinutes(AuthConfig::integer('email_changes.reclaim_expiry_in_minutes'));

        $this->query()->create([
            'user_id' => $user->getKey(),
            'email' => $email,
            'expires_at' => $expiresAt,
            'had_two_factor' => $user->hasConfirmedTwoFactor(),
        ]);

        return $expiresAt;
    }

    /**
     * @return array{id: int|string, since: CarbonInterface, had_two_factor: bool}|null
     */
    public function heldFor(User $user, string $email): ?array
    {
        $held = $this->query()
            ->where('user_id', $user->getKey())
            ->where('email', $email)
            ->where('expires_at', '>', Date::now())
            ->orderBy('id')
            ->first();

        if ($held === null) {
            return null;
        }

        return [
            'id' => $held->id,
            'since' => $held->created_at ?? Date::createFromTimestamp(0),
            'had_two_factor' => $this->query()
                ->where('user_id', $user->getKey())
                ->where('id', '>=', $held->id)
                ->where('had_two_factor', true)
                ->exists(),
        ];
    }

    public function releaseFrom(User $user, int|string $id): void
    {
        $this->query()
            ->where('user_id', $user->getKey())
            ->where('id', '>=', $id)
            ->delete();
    }

    public function releaseAll(User $user): void
    {
        $this->query()
            ->where('user_id', $user->getKey())
            ->delete();
    }

    /**
     * @return Builder<ReclaimableEmail>
     */
    public function holders(string $email): Builder
    {
        return $this->query()
            ->select('user_id')
            ->where('email', $email)
            ->where('expires_at', '>', Date::now());
    }

    public function prune(): int
    {
        return (int) $this->query()
            ->where('expires_at', '<=', Date::now())
            ->delete();
    }

    /**
     * @return Builder<ReclaimableEmail>
     */
    protected function query(): Builder
    {
        // On the users' connection, as holders() is used inside queries for users.
        return AuthConfig::reclaimableEmailModel()::on(AuthConfig::userModel()::query()->getModel()->getConnectionName());
    }
}
