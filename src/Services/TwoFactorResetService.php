<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Events\TwoFactorResetCompleted;
use Haztakki\Auth\Events\TwoFactorResetRequested;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\EmailUrl;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\MailTime;
use Haztakki\Auth\Support\TwoFactorResetWindow;
use Illuminate\Support\Facades\Date;

class TwoFactorResetService
{
    public function __construct(
        protected SignInService $signInService,
        protected TwoFactorService $twoFactorService,
        protected ThrottleService $throttleService,
    ) {}

    public function canRequest(): bool
    {
        $user = $this->signInService->twoFactorChallengedUser();

        return Feature::TwoFactorReset->isEnabled()
            && $user instanceof User
            && $this->refusal($user) === null;
    }

    public function request(): CarbonInterface
    {
        Feature::TwoFactorReset->ensureEnabled();

        $user = $this->passwordChallengedUserOrFail();

        if ($this->isPending($user)) {
            return $this->availableAt($user);
        }

        $this->throttleService->hit('two_factor_reset', (string) $user->getKey(), 'code');

        $user->forceFill([
            'two_factor_reset_requested_at' => Date::now(),
        ])
            ->save();

        $availableAt = $this->availableAt($user);

        $user->notify(AuthConfig::notification('two_factor_reset_requested', $availableAt, $this->cancelUrl($user)));

        TwoFactorResetRequested::dispatch($user, $availableAt);

        return $availableAt;
    }

    public function sendCompletionLink(): void
    {
        Feature::TwoFactorReset->ensureEnabled();

        $user = $this->passwordChallengedUserOrFail();

        if (! $this->isPending($user)) {
            throw Errors::on('code', 'Ask to turn off two-factor authentication first.');
        }

        $availableAt = $this->availableAt($user);

        if ($availableAt->isFuture()) {
            throw Errors::on('code', 'You can turn off two-factor authentication after :time.', [
                'time' => MailTime::format($availableAt),
            ]);
        }

        $this->throttleService->hit('two_factor_reset', (string) $user->getKey(), 'code');

        $user->notify(AuthConfig::notification('two_factor_reset_ready', $this->lapsesAt($user), $this->completeUrl($user)));
    }

    /**
     * @internal
     */
    public function completeFromLink(User $user, int $requestedAt): bool
    {
        return $user->getConnection()->transaction(function () use ($user, $requestedAt): bool {
            $user->newQuery()
                ->whereKey($user->getKey())
                ->lockForUpdate()
                ->first();

            $user->refresh();

            if (
                $user->two_factor_reset_requested_at?->getTimestamp() !== $requestedAt
                || ! $this->isPending($user)
                || $this->availableAt($user)->isFuture()
                || $user->password_reset_at !== null
            ) {
                return false;
            }

            $user->forceFill([
                'two_factor_reset_requested_at' => null,
            ])
                ->save();

            $this->twoFactorService->forceDisable($user);

            TwoFactorResetCompleted::dispatch($user);

            return true;
        });
    }

    public function cancel(User $user): bool
    {
        if (! $this->isPending($user)) {
            return false;
        }

        $this->twoFactorService->forgetResetRequest($user);

        return true;
    }

    /**
     * @internal
     */
    public function cancelFromLink(User $user, int $requestedAt): bool
    {
        return $user->two_factor_reset_requested_at?->getTimestamp() === $requestedAt && $this->cancel($user);
    }

    public function isPending(User $user): bool
    {
        return TwoFactorResetWindow::isPending($user);
    }

    public function availableAt(User $user): CarbonInterface
    {
        return TwoFactorResetWindow::availableAt($user);
    }

    public function lapsesAt(User $user): CarbonInterface
    {
        return TwoFactorResetWindow::lapsesAt($user);
    }

    /**
     * @internal
     */
    public function cancelUrl(User $user): string
    {
        return EmailUrl::signed('two_factor_reset_cancel', $user, $this->lapsesAt($user), [
            'requested' => $user->two_factor_reset_requested_at?->getTimestamp(),
        ]);
    }

    /**
     * @internal
     */
    public function completeUrl(User $user): string
    {
        return EmailUrl::signed('two_factor_reset_complete', $user, $this->lapsesAt($user), [
            'requested' => $user->two_factor_reset_requested_at?->getTimestamp(),
        ]);
    }

    protected function passwordChallengedUserOrFail(): User
    {
        $user = $this->signInService->twoFactorChallengedUserOrFail();
        $refusal = $this->refusal($user);

        if ($refusal !== null) {
            throw Errors::on('code', $refusal);
        }

        return $user;
    }

    protected function refusal(User $user): ?string
    {
        return match (true) {
            $this->signInService->challengeFirstFactor() !== FirstFactor::Password => 'Sign in with your password to turn off two-factor authentication.',
            $user->password_reset_at !== null => 'Your password was reset by email, so two-factor authentication can\'t be turned off by email.',
            default => null,
        };
    }
}
