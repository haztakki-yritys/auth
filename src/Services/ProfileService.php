<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\PhoneChange;
use Haztakki\Auth\Enums\ReclaimResult;
use Haztakki\Auth\Events\AccountReclaimed;
use Haztakki\Auth\Events\EmailChanged;
use Haztakki\Auth\Events\PhoneChanged;
use Haztakki\Auth\Events\StolenAccountReturned;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\EmailUrl;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PasswordFingerprint;
use Haztakki\Auth\Support\PhoneNumber;
use Haztakki\Auth\Support\RecipientLocale;
use Haztakki\Auth\Support\Strings;
use Illuminate\Auth\Passwords\PasswordBroker;
use Illuminate\Notifications\Notification as BaseNotification;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use LogicException;

// Each method saves onto the User it's given, so the caller never needs to refresh it.
class ProfileService
{
    public function __construct(
        protected OneTimeCodeService $oneTimeCodeService,
        protected ThrottleService $throttleService,
        protected AccountSecurityService $accountSecurityService,
        protected ReclaimableEmailService $reclaimableEmailService,
        protected ConfirmationSessionService $confirmationSessionService,
    ) {}

    /**
     * @template TUser of User
     *
     * @param  TUser  $user
     * @param  array{name: string, email: string|null, phone?: string|null}  $input
     * @return TUser
     */
    public function update(User $user, array $input): User
    {
        $user->getConnection()->transaction(function () use ($user, $input): void {
            if (! PasswordFingerprint::isUnchanged($user)) {
                throw Errors::accountChanged('email');
            }

            $this->lockAndRefresh($user);

            $changesPhone = Feature::Phone->isEnabled() && array_key_exists('phone', $input);

            $phone = $changesPhone ? Strings::filled($input['phone']) : null;

            if ($phone !== null) {
                $this->ensurePhoneCanBeAdded($user, $phone);
            }

            $newEmail = $this->newEmail($user, $input['email']);

            if ($newEmail !== null) {
                $this->stageEmail($user, $newEmail);
            }

            $user->forceFill([
                'name' => $input['name'],
            ]);

            if ($changesPhone) {
                $this->stagePhone($user, $phone);
            }

            $phoneToVerify = $this->phoneToVerify($user);

            $phoneToRemove = $this->phoneToRemove($user);

            if ($phoneToVerify !== null || $phoneToRemove !== null) {
                $this->throttlePhoneCodes($user);
            }

            $this->saveChanges($user);

            $this->sendConfirmations($user, $newEmail, $phoneToVerify, $phoneToRemove);
        });

        return $user;
    }

    /**
     * @template TUser of User
     *
     * @param  TUser  $user
     * @return TUser
     */
    public function requestPhoneRemoval(User $user): User
    {
        Feature::Phone->ensureEnabled();

        $this->ensureHasPhone($user);

        return $this->update($user, [
            'name' => $user->name,
            'email' => $user->email,
            'phone' => null,
        ]);
    }

    /**
     * @template TUser of User
     *
     * @param  TUser  $user
     * @return TUser
     */
    public function verifyPhone(User $user, string $code): User
    {
        Feature::Phone->ensureEnabled();

        $user->refresh();

        $removing = $user->pending_phone_removal;

        $phone = $removing ? $this->currentPhoneOrFail($user) : $this->pendingPhoneOrFail($user);

        $this->ensureValidCode($user, $phone, $removing ? OneTimeCodePurpose::RemovePhone : OneTimeCodePurpose::VerifyPhone, $code);

        $change = $user->getConnection()->transaction(function () use ($user, $removing, $phone): PhoneChange {
            $this->lockAndRefresh($user);

            $this->ensureSamePhoneChange($user, $removing, $phone);

            if ($removing) {
                $user->fillWithoutPhone()->save();

                return PhoneChange::Removed;
            }

            $this->ensurePhoneAvailable($user, $phone);

            $change = $user->hasPhone() ? PhoneChange::Replaced : PhoneChange::Added;

            $user->fillVerifiedPhone($phone)->save();

            return $change;
        });

        $user->notify(AuthConfig::notification('phone_changed', $change, $phone));

        PhoneChanged::dispatch($user, $change);

        return $user;
    }

    public function resendPhoneVerification(User $user): void
    {
        Feature::Phone->ensureEnabled();

        $this->throttlePhoneCodes($user);

        if ($user->pending_phone_removal) {
            $this->resendRemovalCode($user);

            return;
        }

        $this->resendVerificationCode($user);
    }

    // For an administrator, who can't confirm it's them for someone else, so check who's asking first. The new address
    // still confirms the change. Without $allowReclaim, neither the old address nor one before it can take the
    // account back, and the old one isn't told of the change, as when it belongs to whoever took the account.
    /**
     * @template TUser of User
     *
     * @param  TUser  $user
     * @return TUser
     */
    public function startEmailChange(User $user, string $email, bool $allowReclaim = true): User
    {
        $email = $user::normaliseEmail($email);

        $user->getConnection()->transaction(function () use ($user, $email, $allowReclaim): void {
            $this->lockAndRefresh($user);

            $this->ensureEmailAvailable($user, $email);

            if ($email === $user->email) {
                return;
            }

            $this->throttleService->hit('email_changes', (string) $user->getKey(), 'email');

            $user->forceFill([
                'pending_email' => $email,
                'pending_email_reclaimable' => $allowReclaim,
            ])
                ->save();

            $this->sendEmailChangeConfirmation($user, $email, RecipientLocale::forSomeoneElse($user));
        });

        return $user;
    }

    // For an administrator giving an account back to its owner, so check who's asking first. The owner's address takes
    // over at once but unconfirmed, so nothing sent to the old one opens the account in the meantime. Choosing a
    // password from the link sent to it confirms it.
    /**
     * @template TUser of User
     *
     * @param  TUser  $user
     * @return TUser
     */
    public function returnStolenAccount(User $user, string $email): User
    {
        $email = $user::normaliseEmail($email);

        $passwordBroker = $this->passwordBroker();

        [$oldEmail, $removed] = $user->getConnection()->transaction(function () use ($user, $email, $passwordBroker): array {
            $this->lockAndRefresh($user);

            $this->ensureEmailAvailable($user, $email);

            $oldEmail = $user->email;

            // Reset links are kept by address, so the old one's goes before the address does.
            if ($oldEmail !== null) {
                $passwordBroker->deleteToken($user);
            }

            $this->reclaimableEmailService->releaseAll($user);

            $user->forceFill([
                'email' => $email,
                'email_verified_at' => null,
            ])
                ->save();

            return [$oldEmail, $this->accountSecurityService->secureAccount($user)];
        });

        if ($oldEmail !== $email) {
            EmailChanged::dispatch($user, $oldEmail, $email);
        }

        StolenAccountReturned::dispatch($user, $email, $removed);

        $user->sendPasswordResetNotification($passwordBroker->createToken($user));

        return $user;
    }

    public function cancelEmailChange(User $user): bool
    {
        $email = Strings::filled($user->pending_email);

        if ($email === null) {
            return false;
        }

        $user->forceFill([
            'pending_email' => null,
        ])
            ->save();

        $user->notify(AuthConfig::notification('email_change_cancelled', $email));

        return true;
    }

    public function cancelPhoneChange(User $user): bool
    {
        Feature::Phone->ensureEnabled();

        $phone = $this->phoneBeingChanged($user);

        $user->forceFill([
            'pending_phone' => null,
            'pending_phone_removal' => false,
        ]);

        if (! $user->isDirty()) {
            return false;
        }

        $user->save();

        if ($phone !== null) {
            $user->notify(AuthConfig::notification('phone_change_cancelled', $phone));
        }

        return true;
    }

    // The link is only for the account that asked, so another account
    // signed in on the same browser can't take the address with it.
    public function confirmEmailChangeAs(User $signedInUser, User $user, string $email): bool
    {
        return $user->is($signedInUser) && $this->confirmEmailChange($user, $email);
    }

    public function confirmEmailChange(User $user, string $email): bool
    {
        $changed = $user->getConnection()->transaction(function () use ($user, $email): ?array {
            $this->lockAndRefresh($user);

            if ($user->pending_email !== $email || $this->isEmailTaken($user, $email)) {
                return null;
            }

            $oldEmail = $user->email;

            if (! $user->pending_email_reclaimable) {
                $this->reclaimableEmailService->releaseAll($user);
            }

            $reclaimExpiresAt = $oldEmail !== null && $user->hasVerifiedEmail() && $user->pending_email_reclaimable
                ? $this->reclaimableEmailService->hold($user, $oldEmail)
                : null;

            $user->fillVerifiedEmail($email)->save();

            return [$oldEmail, $reclaimExpiresAt];
        });

        if ($changed === null) {
            return false;
        }

        [$oldEmail, $reclaimExpiresAt] = $changed;

        if ($oldEmail !== null && $reclaimExpiresAt instanceof CarbonInterface) {
            $this->notifyAddress($oldEmail, AuthConfig::notification('email_changed', $oldEmail, $email, $this->reclaimAccountUrl($user, $oldEmail, $reclaimExpiresAt)), RecipientLocale::for($user));
        }

        $user->notify(AuthConfig::notification('email_changed', $oldEmail, $email));

        EmailChanged::dispatch($user, $oldEmail, $email);

        return true;
    }

    public function reclaimAccount(User $user, string $email): ReclaimResult
    {
        $email = $user::normaliseEmail($email);

        $reclaimed = $user->getConnection()->transaction(function () use ($user, $email): ReclaimResult|array {
            $this->lockAndRefresh($user);

            $held = $this->reclaimableEmailService->heldFor($user, $email);

            if ($held === null) {
                return $user->email === $email && $user->hasVerifiedEmail() ? ReclaimResult::AlreadyReclaimed : ReclaimResult::Failed;
            }

            if ($this->isEmailTaken($user, $email)) {
                return ReclaimResult::Failed;
            }

            $replacedEmail = $user->email;

            $user->fillVerifiedEmail($email)->save();

            $this->reclaimableEmailService->releaseFrom($user, $held['id']);

            $removed = $this->accountSecurityService->secureReclaimedAccount($user, $held['since']);

            return [$held['had_two_factor'], $replacedEmail, $removed];
        });

        if ($reclaimed instanceof ReclaimResult) {
            return $reclaimed;
        }

        [$hadTwoFactor, $replacedEmail, $removed] = $reclaimed;

        if ($replacedEmail !== null && $replacedEmail !== $email) {
            $this->notifyAddress($replacedEmail, AuthConfig::notification('account_reclaimed', $email), RecipientLocale::for($user));
        }

        AccountReclaimed::dispatch($user, $email, $removed);

        return match (true) {
            $user->hasTwoFactorData() => ReclaimResult::ReclaimedTwoFactorKept,
            $hadTwoFactor || in_array('two_factor', $removed, true) => ReclaimResult::ReclaimedTwoFactorRemoved,
            default => ReclaimResult::Reclaimed,
        };
    }

    public function resendEmailChangeConfirmation(User $user): void
    {
        $email = Strings::filled($user->pending_email);

        if ($email === null) {
            return;
        }

        $this->throttleService->hit('email_changes', (string) $user->getKey(), 'email');

        $this->sendEmailChangeConfirmation($user, $email);
    }

    public function resendEmailVerification(User $user): void
    {
        Feature::EmailVerification->ensureEnabled();

        $this->throttleService->hit('email_verifications', (string) $user->getKey(), 'email');

        $user->sendEmailVerificationNotification();
    }

    protected function newEmail(User $user, ?string $email): ?string
    {
        // An address is never taken away here, only changed or added.
        if ($email === null) {
            return null;
        }

        $email = $user::normaliseEmail($email);

        return $email !== $user->email && $email !== $user->pending_email ? $email : null;
    }

    protected function stageEmail(User $user, string $email): void
    {
        $this->confirmationSessionService->ensureConfirmed($user, 'email', 'haztakki-auth::identity_confirmation.required_before.changing_email');

        $this->throttleService->hit('email_changes', (string) $user->getKey(), 'email');

        $user->forceFill([
            'pending_email' => $email,
            'pending_email_reclaimable' => true,
        ]);
    }

    protected function ensureHasPhone(User $user): void
    {
        if (! $user->hasPhone()) {
            throw Errors::on('phone', 'haztakki-auth::profile.no_phone_to_remove');
        }
    }

    // The code was checked before the row was locked, so a change made since then voids it.
    protected function ensureSamePhoneChange(User $user, bool $removing, string $phone): void
    {
        if ($removing !== $user->pending_phone_removal || $phone !== ($removing ? $user->phone : $user->pending_phone)) {
            throw Errors::codeIncorrectOrExpired();
        }
    }

    protected function throttlePhoneCodes(User $user): void
    {
        $this->throttleService->hitAll([
            'phone_confirmations' => (string) $user->getKey(),
            'phone_confirmations_daily' => (string) $user->getKey(),
        ], 'phone');
    }

    protected function ensurePhoneCanBeAdded(User $user, string $phone): void
    {
        PhoneNumber::ensureValid($phone);

        if ($phone !== $user->phone && $phone !== $user->pending_phone) {
            $this->confirmationSessionService->ensureConfirmed($user, 'phone', 'haztakki-auth::identity_confirmation.required_before.adding_phone');
        }
    }

    protected function stagePhone(User $user, ?string $phone): void
    {
        $currentPhone = Strings::filled($user->phone);

        if ($phone === null) {
            $user->forceFill([
                'pending_phone' => null,
                'pending_phone_removal' => $currentPhone !== null,
            ]);

            return;
        }

        if ($phone === $currentPhone) {
            $user->forceFill([
                'pending_phone' => null,
                'pending_phone_removal' => false,
            ]);

            return;
        }

        if ($phone !== Strings::filled($user->pending_phone)) {
            $user->forceFill([
                'pending_phone' => $phone,
                'pending_phone_removal' => false,
            ]);
        }
    }

    protected function phoneToVerify(User $user): ?string
    {
        return $user->isDirty('pending_phone') ? Strings::filled($user->pending_phone) : null;
    }

    protected function phoneToRemove(User $user): ?string
    {
        return $user->isDirty('pending_phone_removal') && $user->pending_phone_removal ? Strings::filled($user->phone) : null;
    }

    protected function saveChanges(User $user): void
    {
        if ($user->isDirty()) {
            $user->save();
        }
    }

    protected function sendConfirmations(User $user, ?string $newEmail, ?string $phoneToVerify, ?string $phoneToRemove): void
    {
        if ($newEmail !== null) {
            $this->sendEmailChangeConfirmation($user, $newEmail);
        }

        if ($phoneToVerify !== null) {
            $this->oneTimeCodeService->sendVerification($user, $phoneToVerify);
        }

        if ($phoneToRemove !== null) {
            $this->oneTimeCodeService->sendRemoval($user, $phoneToRemove);
        }
    }

    protected function currentPhoneOrFail(User $user): string
    {
        $phone = Strings::filled($user->phone);

        if ($phone === null) {
            throw Errors::on('code', 'haztakki-auth::profile.no_phone_removal_pending');
        }

        return $phone;
    }

    protected function ensureValidCode(User $user, string $phone, OneTimeCodePurpose $purpose, string $code): void
    {
        if (! $this->oneTimeCodeService->verifySms($phone, $purpose, $code, $user) instanceof OneTimeCode) {
            throw Errors::codeIncorrectOrExpired();
        }
    }

    protected function pendingPhoneOrFail(User $user): string
    {
        $pendingPhone = Strings::filled($user->pending_phone);

        if ($pendingPhone === null) {
            throw Errors::on('code', 'haztakki-auth::profile.no_phone_verification_pending');
        }

        return $pendingPhone;
    }

    protected function ensurePhoneAvailable(User $user, string $phone): void
    {
        if (PhoneNumber::belongsToAnotherUser($phone, $user)) {
            throw Errors::phoneInUse('code');
        }
    }

    protected function resendRemovalCode(User $user): void
    {
        $phone = Strings::filled($user->phone);

        if ($phone !== null) {
            $this->oneTimeCodeService->sendRemoval($user, $phone);
        }
    }

    protected function resendVerificationCode(User $user): void
    {
        $pendingPhone = Strings::filled($user->pending_phone);

        if ($pendingPhone !== null) {
            $this->oneTimeCodeService->sendVerification($user, $pendingPhone);
        }
    }

    protected function phoneBeingChanged(User $user): ?string
    {
        return $user->pending_phone_removal ? Strings::filled($user->phone) : Strings::filled($user->pending_phone);
    }

    // Only for an administrator, who can look anybody up. In the account itself, saying so would reveal who has one.
    protected function ensureEmailAvailable(User $user, string $email): void
    {
        if ($this->isEmailTaken($user, $email)) {
            throw Errors::emailInUse();
        }
    }

    protected function isEmailTaken(User $user, string $email): bool
    {
        return $user::emailIsInUse($email, except: $user);
    }

    // An address on its own has no language, so the email is sent in its account's.
    protected function notifyAddress(string $email, BaseNotification $notification, string $locale): void
    {
        Notification::route('mail', $email)->notify($notification->locale($locale));
    }

    // Laravel's contract for a broker can't make or remove a link's token on its own.
    protected function passwordBroker(): PasswordBroker
    {
        $broker = Password::broker(AuthConfig::passwordBroker());

        return $broker instanceof PasswordBroker ? $broker : throw new LogicException('Returning a stolen account needs Laravel\'s own password broker.');
    }

    protected function sendEmailChangeConfirmation(User $user, string $email, ?string $locale = null): void
    {
        $url = EmailUrl::signed('email_change_confirm', $user, Date::now()->addMinutes(AuthConfig::integer('email_changes.expiry_in_minutes')), [
            'email' => $email,
        ]);

        $this->notifyAddress($email, AuthConfig::notification('confirm_email_change', $email, $url), $locale ?? RecipientLocale::for($user));
    }

    protected function lockAndRefresh(User $user): void
    {
        $user->newQuery()
            ->whereKey($user->getKey())
            ->lockForUpdate()
            ->first();

        $user->refresh();
    }

    protected function reclaimAccountUrl(User $user, string $oldEmail, CarbonInterface $expiresAt): string
    {
        return EmailUrl::signed('account_reclaim', $user, $expiresAt, [
            'email' => $oldEmail,
        ]);
    }
}
