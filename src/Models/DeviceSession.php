<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Database\Factories\DeviceSessionFactory;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\UseFactory;
use Illuminate\Database\Eloquent\Attributes\WithoutTimestamps;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;
use LogicException;

/**
 * @property int $id
 * @property string $uuid
 * @property int $user_id
 * @property string|null $session_id
 * @property string|null $token_hash
 * @property string|null $token_key_id
 * @property string|null $dpop_jkt
 * @property list<string>|null $abilities
 * @property string|null $client_name
 * @property string|null $client_platform
 * @property string|null $client_version
 * @property string|null $device_name
 * @property Carbon|null $expires_at
 * @property Carbon|null $confirmed_at
 * @property ConfirmationMethod|null $confirmed_method
 * @property Carbon|null $created_at
 * @property string|null $ip_address
 * @property string|null $user_agent
 * @property int $last_activity
 * @property string|null $remember_choice
 * @property Carbon|null $remembered_until
 * @property-read User|null $user
 */
#[Fillable([
    'user_id',
    'session_id',
    'ip_address',
    'user_agent',
    'last_activity',
    'remember_choice',
    'remembered_until',
    'client_name',
    'client_platform',
    'client_version',
    'device_name',
])]
#[Hidden([
    'session_id',
    'user_id',
    'token_hash',
    'token_key_id',
    'dpop_jkt',
    'confirmed_at',
    'confirmed_method',
])]
#[UseFactory(DeviceSessionFactory::class)]
#[WithoutTimestamps]
class DeviceSession extends Model
{
    use HasConfiguredIdentifier;

    /**
     * @use HasFactory<DeviceSessionFactory>
     */
    use HasFactory;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'last_activity' => 'integer',
            'remembered_until' => 'datetime',
            'abilities' => 'array',
            'expires_at' => 'datetime',
            'confirmed_at' => 'datetime',
            'confirmed_method' => ConfirmationMethod::class,
            'created_at' => 'datetime',
        ];
    }

    protected static function booted(): void
    {
        static::saving(function (DeviceSession $device): void {
            if (($device->session_id === null) === ($device->token_hash === null)) {
                throw new LogicException('A device session has either a session ID or a token hash, never both and never neither.');
            }
        });
    }

    public function isToken(): bool
    {
        return $this->token_hash !== null;
    }

    /**
     * Whether the token is bound to a key held by the application (DPoP), so it is useless without the key.
     */
    public function isBound(): bool
    {
        return $this->dpop_jkt !== null;
    }

    /**
     * A browser session can do anything its user can. A token can do what it was issued for.
     */
    public function can(string $ability): bool
    {
        if (! $this->isToken()) {
            return true;
        }

        $abilities = $this->abilities ?? [];

        return in_array('*', $abilities, true) || in_array($ability, $abilities, true);
    }

    public function isRemembered(): bool
    {
        return $this->remember_choice !== null;
    }

    public function isRememberedForever(): bool
    {
        return $this->isRemembered() && $this->remembered_until === null;
    }

    public function getTable(): string
    {
        return $this->table ?? AuthConfig::table('device_sessions');
    }

    /**
     * @return BelongsTo<User, $this>
     */
    public function user(): BelongsTo
    {
        return $this->belongsTo(AuthConfig::userModel(), 'user_id');
    }

    public function isFor(User $user): bool
    {
        return $this->user_id === $user->getKey();
    }
}
