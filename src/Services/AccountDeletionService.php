<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\AccountDeleted;
use Haztakki\Auth\Events\AccountDeleting;
use Haztakki\Auth\Events\AccountDeletionCancelled;
use Haztakki\Auth\Events\AccountDeletionScheduled;
use Haztakki\Auth\Events\DeviceSessionEnded;
use Haztakki\Auth\Exceptions\AccountNotDeleted;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\StoredSession;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection as EloquentCollection;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Exceptions;
use Throwable;

class AccountDeletionService
{
    public function __construct(
        protected DeviceSessionService $deviceSessionService,
    ) {}

    public function schedule(User $user): void
    {
        Feature::AccountDeletion->ensureEnabled();

        if ($user->isScheduledForDeletion()) {
            return;
        }

        $deletesAt = Date::now()->addDays(AuthConfiguration::integer('account_deletion.grace_period_in_days'));

        $user->forceFill([
            'deletion_scheduled_at' => $deletesAt,
        ])
            ->save();

        $user->notify(AuthConfiguration::notification('account_deletion_scheduled', $deletesAt));

        AccountDeletionScheduled::dispatch($user, $deletesAt);
    }

    public function cancel(User $user): bool
    {
        Feature::AccountDeletion->ensureEnabled();

        if (! $this->clear($user)) {
            return false;
        }

        $user->notify(AuthConfiguration::notification('account_deletion_cancelled'));

        AccountDeletionCancelled::dispatch($user);

        return true;
    }

    /**
     * @internal
     */
    public function cancelEvenWhenOff(User $user): void
    {
        if (Feature::AccountDeletion->isEnabled()) {
            $this->cancel($user);
        } else {
            $this->clear($user);
        }
    }

    public function deleteDue(): int
    {
        if (! Feature::AccountDeletion->isEnabled()) {
            return 0;
        }

        $deleted = 0;

        $this->dueQuery()
            ->select((new (AuthConfiguration::userModel()))->getQualifiedKeyName())
            ->lazyById()
            ->each(function (User $due) use (&$deleted): void {
                if ($this->deleteIfStillDue($due->getKey())) {
                    $deleted++;
                }
            });

        return $deleted;
    }

    protected function deleteIfStillDue(mixed $key): bool
    {
        try {
            return $this->dueQuery()
                ->getConnection()
                ->transaction(function () use ($key): bool {
                    $user = $this->dueQuery()
                        ->whereKey($key)
                        ->lockForUpdate()
                        ->first();

                    if (! $user instanceof User) {
                        return false;
                    }

                    AccountDeleting::dispatch($user);

                    $sessions = $this->deviceSessionService->forUser($user);

                    $email = $user->email;

                    if ($user->delete() !== true) {
                        throw new AccountNotDeleted;
                    }

                    $user->getConnection()->afterCommit(function () use ($sessions, $key, $email): void {
                        $this->finishDeletion($sessions, $key, $email);
                    });

                    return true;
                });
        } catch (AccountNotDeleted) {
            return false;
        } catch (Throwable $exception) {
            Exceptions::report($exception);

            return false;
        }
    }

    /**
     * @param  EloquentCollection<int, DeviceSession>  $sessions
     */
    protected function finishDeletion(EloquentCollection $sessions, mixed $key, string $email): void
    {
        try {
            $this->endSessions($sessions);

            AccountDeleted::dispatch(is_int($key) ? $key : (string) $key, $email);
        } catch (Throwable $exception) {
            Exceptions::report($exception);
        }
    }

    // The foreign key has usually removed the rows with the
    // account already, so each one is said to have ended
    // without asking whether this delete removed it.
    /**
     * @param  EloquentCollection<int, DeviceSession>  $sessions
     */
    protected function endSessions(EloquentCollection $sessions): void
    {
        AuthConfiguration::deviceSessionModel()::query()
            ->whereKey($sessions->modelKeys())
            ->delete();

        foreach ($sessions as $deviceSession) {
            if ($deviceSession->hasSession()) {
                StoredSession::end($deviceSession->session_id);
            }

            DeviceSessionEnded::dispatch($deviceSession, DeviceSessionEndReason::AccountDeleted);
        }
    }

    /**
     * @return Builder<User>
     */
    protected function dueQuery(): Builder
    {
        return AuthConfiguration::userModel()::query()->where('deletion_scheduled_at', '<=', Date::now());
    }

    protected function clear(User $user): bool
    {
        if (! $user->isScheduledForDeletion()) {
            return false;
        }

        $user->forceFill([
            'deletion_scheduled_at' => null,
        ])
            ->save();

        return true;
    }
}
