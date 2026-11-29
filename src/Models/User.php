<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\Concerns\HasAuthAttributes;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Haztakki\Auth\Models\Concerns\ManagesDevices;
use Haztakki\Auth\Models\Concerns\ManagesPassword;
use Haztakki\Auth\Models\Concerns\ManagesProfile;
use Haztakki\Auth\Models\Concerns\ManagesTwoFactor;
use Haztakki\Auth\Notifications\QueuedResetPassword;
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
 * The application's user model extends this one. The package's migrations add
 * its columns to the users table. There must be no unique index on
 * "pending_email" or "pending_phone": a pending value is
 * unconfirmed, and whoever confirms it first gets it.
 *
 * @property int $id
 * @property string $uuid
 * @property string $name
 * @property string $email
 * @property string|null $pending_email
 * @property Carbon|null $email_verified_at
 * @property string|null $phone
 * @property string|null $pending_phone
 * @property Carbon|null $phone_verified_at
 * @property bool $pending_phone_removal
 * @property string $password
 * @property string|null $two_factor_secret
 * @property string|null $two_factor_recovery_codes
 * @property Carbon|null $two_factor_confirmed_at
 * @property string|null $remember_token
 * @property-read string|null $sqid
 */
class User extends Authenticatable implements MustVerifyEmail, PasskeyUser
{
    use HasAuthAttributes;
    use HasConfiguredIdentifier;

    /** @use HasFactory<Factory<static>> */
    use HasFactory;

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
     * @return HasMany<RecognisedDevice, $this>
     */
    public function recognisedDevices(): HasMany
    {
        return $this->hasMany(AuthConfig::recognisedDeviceModel(), 'user_id');
    }

    /**
     * Sent once any surrounding transaction commits, such as the one
     * that creates the account, so a rolled-back sign-up sends
     * nothing and a mail failure cannot undo a sign-up.
     */
    public function sendEmailVerificationNotification(): void
    {
        $this->getConnection()->afterCommit(fn () => parent::sendEmailVerificationNotification());
    }

    /**
     * Queued, so the time it takes doesn't show which addresses
     * have accounts.
     *
     * @param  string  $token
     */
    public function sendPasswordResetNotification($token): void
    {
        $this->notify(new QueuedResetPassword($token));
    }

    public function hasPhone(): bool
    {
        return is_string($this->phone) && $this->phone !== '';
    }

    public function hasConfirmedTwoFactor(): bool
    {
        return $this->two_factor_confirmed_at !== null;
    }

    public function hasTwoFactorData(): bool
    {
        return $this->two_factor_secret !== null
            || $this->two_factor_recovery_codes !== null
            || $this->hasConfirmedTwoFactor();
    }
}
