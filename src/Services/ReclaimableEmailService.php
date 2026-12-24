<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\User;
use Illuminate\Database\Query\Builder;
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
            ->addMinutes(AuthConfiguration::integer('email_changes.reclaim_expiry_in_minutes'));

        $this->query()->insert([
            'user_id' => $user->getKey(),
            'email' => $email,
            'expires_at' => $expiresAt,
            'had_two_factor' => $user->hasConfirmedTwoFactor(),
            'created_at' => Date::now(),
        ]);

        return $expiresAt;
    }

    /**
     * @return array{id: int, since: CarbonInterface, had_two_factor: bool}|null
     */
    public function heldFor(User $user, string $email): ?array
    {
        $row = $this->query()
            ->where('user_id', $user->getKey())
            ->where('email', $email)
            ->where('expires_at', '>', Date::now())
            ->orderBy('id')
            ->first(['id', 'created_at', 'had_two_factor']);

        if ($row === null) {
            return null;
        }

        return [
            'id' => (int) $row->id,
            'since' => is_string($row->created_at) ? Date::parse($row->created_at) : Date::createFromTimestamp(0),
            'had_two_factor' => $this->query()
                ->where('user_id', $user->getKey())
                ->where('id', '>=', $row->id)
                ->where('had_two_factor', true)
                ->exists(),
        ];
    }

    public function releaseFrom(User $user, int $id): void
    {
        $this->query()
            ->where('user_id', $user->getKey())
            ->where('id', '>=', $id)
            ->delete();
    }

    public function holders(string $email): Builder
    {
        return $this->query()
            ->select('user_id')
            ->where('email', $email)
            ->where('expires_at', '>', Date::now());
    }

    public function prune(): int
    {
        return $this->query()
            ->where('expires_at', '<=', Date::now())
            ->delete();
    }

    protected function query(): Builder
    {
        return AuthConfiguration::userModel()::query()
            ->getConnection()
            ->table(AuthConfiguration::table('reclaimable_emails'));
    }
}
