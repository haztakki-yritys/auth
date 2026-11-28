<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\Concerns\HasSqids;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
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
#[Fillable([
    'name',
    'email',
    'password',
])]
#[Hidden([
    'password',
    'two_factor_secret',
    'two_factor_recovery_codes',
    'remember_token',
])]
class User extends Authenticatable implements MustVerifyEmail, PasskeyUser
{
    /** @use HasFactory<Factory<static>> */
    use HasFactory;

    use HasSqids;
    use Notifiable;
    use PasskeyAuthenticatable;

    /**
     * @var array<string, mixed>
     */
    protected $attributes = [
        'pending_phone_removal' => false,
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'phone_verified_at' => 'datetime',
            'pending_phone_removal' => 'boolean',
            'password' => 'hashed',
            'two_factor_confirmed_at' => 'datetime',
        ];
    }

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

    public function initials(): string
    {
        $initials = Str::initials($this->name, true);

        return Str::length($initials) > 1
            ? Str::substr($initials, 0, 1) . Str::substr($initials, -1)
            : $initials;
    }

    protected static function booted(): void
    {
        static::creating(function (User $user): void {
            if (! $user->hasUuid()) {
                $user->uuid = (string) Str::uuid();
            }
        });
    }

    protected function hasUuid(): bool
    {
        $uuid = $this->getAttribute('uuid');

        return is_string($uuid) && $uuid !== '';
    }
}
