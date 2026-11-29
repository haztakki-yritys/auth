<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\PhoneChange;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\User;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\URL;
use Illuminate\Validation\ValidationException;

class ProfileService
{
    public function __construct(
        protected OneTimeCodeService $oneTimeCodeService,
        protected ThrottleService $throttleService,
        protected AccountSecurityService $accountSecurityService,
    ) {}

    /**
     * The phone number is only changed when phone numbers are switched on
     * and the input has a "phone" key, so a form without the field never
     * removes a number.
     *
     * @param  array{name: string, email: string, phone?: string|null}  $input
     */
    public function update(User $user, array $input): void
    {
        $newEmail = $this->newEmail($user, $input['email']);

        $this->stageChanges($user, $input['name'], $newEmail);

        if (Feature::Phone->isEnabled() && array_key_exists('phone', $input)) {
            $this->stagePhone($user, $this->filled($input['phone']));
        }

        $phoneToVerify = $this->phoneToVerify($user);
        $phoneToRemove = $this->phoneToRemove($user);

        if ($phoneToVerify !== null || $phoneToRemove !== null) {
            $this->throttlePhoneCodes($user);
        }

        $this->saveChanges($user);
        $this->sendConfirmations($user, $newEmail, $phoneToVerify, $phoneToRemove);
    }

    public function verifyPhone(User $user, string $code): void
    {
        Feature::Phone->ensureEnabled();

        if ($user->pending_phone_removal) {
            $this->confirmPhoneRemoval($user, $code);

            return;
        }

        $pendingPhone = $this->pendingPhoneOrFail($user);

        $this->ensureValidCode($user, $pendingPhone, OneTimeCodePurpose::VerifyPhone, $code);
        $this->ensurePhoneAvailable($user, $pendingPhone);

        $change = $user->hasPhone() ? PhoneChange::Replaced : PhoneChange::Added;

        $this->savePhone($user, $pendingPhone);

        $user->notify(AuthConfig::notification('phone_changed', $change, $pendingPhone));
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

    public function cancelPendingEmail(User $user): void
    {
        $email = $this->filled($user->pending_email);

        if ($email === null) {
            return;
        }

        $user->pending_email = null;
        $user->save();

        $user->notify(AuthConfig::notification('email_change_cancelled', $email));
    }

    public function cancelPendingPhone(User $user): void
    {
        Feature::Phone->ensureEnabled();

        $phone = $this->phoneBeingChanged($user);

        $user->pending_phone = null;
        $user->pending_phone_removal = false;

        if (! $user->isDirty()) {
            return;
        }

        $user->save();

        if ($phone !== null) {
            $user->notify(AuthConfig::notification('phone_change_cancelled', $phone));
        }
    }

    public function confirmEmail(User $user, string $email): bool
    {
        if ($user->pending_email !== $email || $this->isEmailTaken($user, $email)) {
            return false;
        }

        $oldEmail = $user->email;

        $this->switchEmail($user, $email);
        $this->notifyEmailChanged($user, $oldEmail, $email);

        return true;
    }

    /**
     * Puts the old address back from the undo link sent to it, even after
     * further changes, as long as no other account has it. The address
     * is verified, since the link proved it, and the account is then
     * secured, because whoever changed the address may still be in.
     */
    public function undoEmailChange(User $user, string $email): bool
    {
        if ($this->isEmailTaken($user, $email)) {
            return false;
        }

        $user->forceFill([
            'email' => $email,
            'pending_email' => null,
            'email_verified_at' => Date::now(),
        ])
            ->save();

        $this->accountSecurityService->secureAccount($user, SignOutReason::EmailChangeUndone);

        return true;
    }

    public function resendEmailConfirmation(User $user): void
    {
        $email = $this->filled($user->pending_email);

        if ($email === null) {
            return;
        }

        $this->throttleService->hit('email_changes', (string) $user->getKey(), 'email');

        $user->notify(AuthConfig::notification('confirm_email_change', $email));
    }

    public function resendEmailVerification(User $user): void
    {
        $this->throttleService->hit('email_verifications', (string) $user->getKey(), 'email');

        $user->sendEmailVerificationNotification();
    }

    protected function filled(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }

    protected function newEmail(User $user, string $email): ?string
    {
        $email = $user::normaliseEmail($email);

        return $email !== $user->email && $email !== $user->pending_email ? $email : null;
    }

    protected function stageChanges(User $user, string $name, ?string $newEmail): void
    {
        if ($newEmail !== null) {
            $this->throttleService->hit('email_changes', (string) $user->getKey(), 'email');

            $user->pending_email = $newEmail;
        }

        $user->name = $name;
    }

    /**
     * Every code is a paid text message, so each account may only send a
     * few, whether from a profile save or a resend.
     */
    protected function throttlePhoneCodes(User $user): void
    {
        $this->throttleService->hit('phone_codes', (string) $user->getKey(), 'phone');
        $this->throttleService->hit('phone_codes_daily', (string) $user->getKey(), 'phone');
    }

    protected function stagePhone(User $user, ?string $phone): void
    {
        $currentPhone = $this->filled($user->phone);

        if ($phone === null) {
            $user->pending_phone = null;
            $user->pending_phone_removal = $currentPhone !== null;

            return;
        }

        if ($phone === $currentPhone) {
            $user->pending_phone = null;
            $user->pending_phone_removal = false;

            return;
        }

        if ($phone !== $this->filled($user->pending_phone)) {
            $user->pending_phone = $phone;
            $user->pending_phone_removal = false;
        }
    }

    protected function phoneToVerify(User $user): ?string
    {
        return $user->isDirty('pending_phone') ? $this->filled($user->pending_phone) : null;
    }

    protected function phoneToRemove(User $user): ?string
    {
        return $user->isDirty('pending_phone_removal') && $user->pending_phone_removal ? $this->filled($user->phone) : null;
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
            $user->notify(AuthConfig::notification('confirm_email_change', $newEmail));
        }

        if ($phoneToVerify !== null) {
            $this->oneTimeCodeService->sendVerification($user, $phoneToVerify);
        }

        if ($phoneToRemove !== null) {
            $this->oneTimeCodeService->sendRemoval($user, $phoneToRemove);
        }
    }

    protected function confirmPhoneRemoval(User $user, string $code): void
    {
        $phone = $this->currentPhoneOrFail($user);

        $this->ensureValidCode($user, $phone, OneTimeCodePurpose::RemovePhone, $code);
        $this->removePhone($user);

        $user->notify(AuthConfig::notification('phone_changed', PhoneChange::Removed, $phone));
    }

    protected function currentPhoneOrFail(User $user): string
    {
        $phone = $this->filled($user->phone);

        if ($phone === null) {
            throw $this->codeError('There is no phone number waiting to be deleted.');
        }

        return $phone;
    }

    protected function codeError(string $message): ValidationException
    {
        return ValidationException::withMessages([
            'code' => Lang::get($message),
        ]);
    }

    protected function ensureValidCode(User $user, string $phone, OneTimeCodePurpose $purpose, string $code): void
    {
        if (! $this->oneTimeCodeService->verify($phone, $purpose, $code, $user) instanceof OneTimeCode) {
            throw $this->codeError('That code is incorrect or has expired.');
        }
    }

    protected function removePhone(User $user): void
    {
        $user->forceFill([
            'phone' => null,
            'pending_phone' => null,
            'phone_verified_at' => null,
            'pending_phone_removal' => false,
        ])
            ->save();
    }

    protected function pendingPhoneOrFail(User $user): string
    {
        $pendingPhone = $this->filled($user->pending_phone);

        if ($pendingPhone === null) {
            throw $this->codeError('There is no phone number waiting to be verified.');
        }

        return $pendingPhone;
    }

    protected function ensurePhoneAvailable(User $user, string $phone): void
    {
        if ($this->isPhoneTaken($user, $phone)) {
            throw $this->codeError('That phone number is already in use.');
        }
    }

    /**
     * Only a verified number counts, so nobody can hold someone else's
     * number by leaving it pending on their own account.
     */
    protected function isPhoneTaken(User $user, string $phone): bool
    {
        return AuthConfig::userModel()::query()
            ->where('phone', $phone)
            ->whereKeyNot($user->getKey())
            ->exists();
    }

    protected function savePhone(User $user, string $phone): void
    {
        $user->forceFill([
            'phone' => $phone,
            'pending_phone' => null,
            'phone_verified_at' => Date::now(),
            'pending_phone_removal' => false,
        ])
            ->save();
    }

    protected function resendRemovalCode(User $user): void
    {
        $phone = $this->filled($user->phone);

        if ($phone !== null) {
            $this->oneTimeCodeService->sendRemoval($user, $phone);
        }
    }

    protected function resendVerificationCode(User $user): void
    {
        $pendingPhone = $this->filled($user->pending_phone);

        if ($pendingPhone !== null) {
            $this->oneTimeCodeService->sendVerification($user, $pendingPhone);
        }
    }

    protected function phoneBeingChanged(User $user): ?string
    {
        return $user->pending_phone_removal ? $this->filled($user->phone) : $this->filled($user->pending_phone);
    }

    protected function isEmailTaken(User $user, string $email): bool
    {
        return AuthConfig::userModel()::query()
            ->where('email', $user::normaliseEmail($email))
            ->whereKeyNot($user->getKey())
            ->exists();
    }

    protected function switchEmail(User $user, string $email): void
    {
        $user->email = $email;
        $user->pending_email = null;
        $user->email_verified_at = null;
        $user->save();

        $user->sendEmailVerificationNotification();
    }

    protected function notifyEmailChanged(User $user, string $oldEmail, string $newEmail): void
    {
        Notification::route('mail', $oldEmail)->notify(AuthConfig::notification('email_changed', $oldEmail, $newEmail, $this->undoEmailChangeUrl($user, $oldEmail)));

        $user->notify(AuthConfig::notification('email_changed', $oldEmail, $newEmail));
    }

    protected function undoEmailChangeUrl(User $user, string $oldEmail): string
    {
        return URL::temporarySignedRoute(AuthConfig::routeName('undo_email_change'), Date::now()->addMinutes(AuthConfig::integer('email_changes.undo_expire')), [
            'user' => $user->identifier(),
            'email' => $oldEmail,
        ]);
    }
}
