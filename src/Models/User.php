<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\InvitationMethod;
use Haztakki\Auth\Models\Concerns\HasAuthAttributes;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Haztakki\Auth\Models\Concerns\ManagesAccount;
use Haztakki\Auth\Models\Concerns\ManagesDevices;
use Haztakki\Auth\Models\Concerns\ManagesPassword;
use Haztakki\Auth\Models\Concerns\ManagesProfile;
use Haztakki\Auth\Models\Concerns\ManagesTwoFactor;
use Haztakki\Auth\Support\Strings;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Support\Carbon;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Laravel\Passkeys\PasskeyAuthenticatable;

/**
 * @property int|string $id
 * @property string $name
 * @property string|null $email
 * @property string|null $pending_email
 * @property bool $pending_email_reclaimable
 * @property Carbon|null $email_verified_at
 * @property string|null $phone
 * @property string|null $pending_phone
 * @property Carbon|null $phone_verified_at
 * @property bool $pending_phone_removal
 * @property string|null $password
 * @property string|null $two_factor_secret
 * @property string|null $two_factor_recovery_codes
 * @property Carbon|null $two_factor_confirmed_at
 * @property string|null $remember_token
 * @property string|null $trusted_devices_token
 * @property Carbon|null $invited_at
 * @property InvitationMethod|null $invited_via
 * @property Carbon|null $deletion_scheduled_at
 * @property Carbon|null $two_factor_reset_requested_at
 * @property Carbon|null $password_reset_at
 */
class User extends Authenticatable implements MustVerifyEmail, PasskeyUser
{
    use HasAuthAttributes;
    use HasConfiguredIdentifier;

    /**
     * @use HasFactory<Factory<static>>
     */
    use HasFactory;

    use ManagesAccount;
    use ManagesDevices;
    use ManagesPassword;
    use ManagesProfile;
    use ManagesTwoFactor;
    use Notifiable;
    use PasskeyAuthenticatable;

    public function getTable(): string
    {
        return $this->table ?? AuthConfig::table('users');
    }

    /**
     * @return HasMany<DeviceSession, $this>
     */
    public function deviceSessions(): HasMany
    {
        return $this->hasMany(AuthConfig::deviceSessionModel(), 'user_id');
    }

    /**
     * @return HasMany<SecurityEvent, $this>
     */
    public function securityEvents(): HasMany
    {
        return $this->hasMany(AuthConfig::securityEventModel(), 'user_id')
            ->latest('created_at')
            ->latest('id');
    }

    /**
     * @return HasMany<SocialAccount, $this>
     */
    public function socialAccounts(): HasMany
    {
        return $this->hasMany(AuthConfig::socialAccountModel(), 'user_id');
    }

    /**
     * @return HasMany<RecognisedDevice, $this>
     */
    public function recognisedDevices(): HasMany
    {
        return $this->hasMany(AuthConfig::recognisedDeviceModel(), 'user_id');
    }

    // A phone lists its passkeys by this, so an account without an address goes by its name.
    public function getPasskeyUsername(): string
    {
        return $this->email ?? $this->getPasskeyDisplayName();
    }

    public function sendEmailVerificationNotification(): void
    {
        if (Feature::EmailVerification->isEnabled() && $this->hasEmail()) {
            $this->getConnection()->afterCommit(function (): void {
                parent::sendEmailVerificationNotification();
            });
        }
    }

    /**
     * @param  string  $token
     */
    public function sendPasswordResetNotification($token): void
    {
        $this->notify(AuthConfig::notification('reset_password', $token));
    }

    public function hasPassword(): bool
    {
        return Strings::filled($this->password) !== null;
    }

    public function hasEmail(): bool
    {
        return Strings::filled($this->email) !== null;
    }

    public function hasPhone(): bool
    {
        return Strings::filled($this->phone) !== null;
    }

    /**
     * @internal
     */
    public function hasVerifiedPhone(): bool
    {
        return $this->phone_verified_at !== null;
    }

    /**
     * @internal
     */
    public function wasPasswordResetByEmail(): bool
    {
        return $this->password_reset_at !== null;
    }

    /**
     * @internal
     */
    public function hasConfirmedTwoFactor(): bool
    {
        return $this->two_factor_confirmed_at !== null;
    }

    /**
     * @internal
     */
    public function hasRequestedTwoFactorReset(): bool
    {
        return $this->two_factor_reset_requested_at !== null;
    }

    /**
     * @internal
     */
    public function hasTwoFactorData(): bool
    {
        return Strings::filled($this->two_factor_secret) !== null
            || Strings::filled($this->two_factor_recovery_codes) !== null
            || $this->hasConfirmedTwoFactor();
    }
}
