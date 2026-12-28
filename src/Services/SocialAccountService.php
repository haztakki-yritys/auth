<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\SocialAccountUnlinked;
use Haztakki\Auth\Models\SocialAccount;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Social\SocialIdentity;
use Haztakki\Auth\Social\SocialProviderFactory;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PasswordFingerprint;
use Illuminate\Support\Collection;

class SocialAccountService
{
    public function __construct(
        protected SocialSignInService $socialSignInService,
        protected SocialProviderFactory $socialProviderFactory,
        protected ConfirmationSessionService $confirmationSessionService,
    ) {}

    public function link(User $user, SocialIdentity $identity): SocialAccount
    {
        Feature::SocialSignIn->ensureEnabled();

        $this->confirmationSessionService->ensureConfirmed($user, 'provider', 'haztakki-auth::identity_confirmation.required_before.adding_sign_in_method');

        $account = $this->socialSignInService->linkedAccount($identity);

        if ($account instanceof SocialAccount && ! $account->isFor($user)) {
            throw Errors::on('provider', 'haztakki-auth::social.linked_elsewhere', [
                'provider' => $this->socialProviderFactory->displayName($identity->provider),
            ]);
        }

        return $account ?? $user->getConnection()->transaction(function () use ($user, $identity): SocialAccount {
            if (! PasswordFingerprint::isUnchanged($user)) {
                throw Errors::accountChanged('provider');
            }

            return $this->socialSignInService->createAccount($user, $identity);
        });
    }

    public function unlink(User $user, SocialAccount $account): void
    {
        Feature::SocialSignIn->ensureEnabled();

        if (! $account->isFor($user)) {
            throw Errors::on('provider', 'haztakki-auth::social.not_on_account');
        }

        // Two removals at once would each see the other's account still there,
        // so the account's row is locked until this one's delete is saved.
        $user->getConnection()->transaction(function () use ($user, $account): void {
            $this->lockAccount($user);

            $this->ensureOtherWayToSignIn($user, $account);

            $account->delete();
        });

        SocialAccountUnlinked::dispatch($user, $account->provider);
    }

    /**
     * @return Collection<int, SocialAccount>
     */
    public function accounts(User $user): Collection
    {
        return $user->socialAccounts()
            ->oldest('created_at')
            ->oldest('id')
            ->get();
    }

    public function hasOtherWayToSignIn(User $user, SocialAccount $without): bool
    {
        return $user->hasPassword()
            || (Feature::Passkeys->isEnabled() && $user->passkeys()->exists())
            || (Feature::Phone->isEnabled() && $user->hasVerifiedPhone() && $user->hasPhone())
            || (Feature::EmailSignIn->isEnabled() && $user->hasVerifiedEmail())
            || $this->hasOtherSocialAccount($user, $without);
    }

    protected function lockAccount(User $user): void
    {
        $user->newQuery()
            ->whereKey($user->getKey())
            ->lockForUpdate()
            ->first();
    }

    protected function ensureOtherWayToSignIn(User $user, SocialAccount $account): void
    {
        if (! $this->hasOtherWayToSignIn($user, $account)) {
            throw Errors::on('provider', 'haztakki-auth::social.last_method');
        }
    }

    protected function hasOtherSocialAccount(User $user, SocialAccount $without): bool
    {
        return $user->socialAccounts()
            ->whereKeyNot($without->getKey())
            ->exists();
    }
}
