<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Database\Factories\DeviceSessionFactory;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Attributes\WithoutTimestamps;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;
use LogicException;

/**
 * @property int|string $id
 * @property int|string $user_id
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
 * @property int|string|null $impersonator_id
 * @property int|string|null $impersonator_device_id
 * @property Carbon|null $trusted_until
 * @property string|null $trust_signature
 * @property string|null $two_factor_setup
 * @property Carbon|null $two_factor_setup_at
 * @property Carbon|null $created_at
 * @property string|null $ip_address
 * @property string|null $user_agent
 * @property int $last_activity
 * @property string|null $remember_choice
 * @property Carbon|null $remembered_until
 * @property-read User|null $user
 * @property-read User|null $impersonator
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
    'trusted_until',
    'trust_signature',
    'two_factor_setup',
    'two_factor_setup_at',
    'impersonator_id',
    'impersonator_device_id',
])]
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
            'trusted_until' => 'datetime',
            'two_factor_setup_at' => 'datetime',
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
     * @phpstan-assert-if-true string $this->session_id
     */
    public function hasSession(): bool
    {
        return $this->session_id !== null;
    }

    // A token for someone acting as the user, who never sees it among their devices.
    public function isImpersonation(): bool
    {
        return $this->impersonator_id !== null;
    }

    public function hasPassedExpiry(): bool
    {
        return $this->expires_at !== null && ! $this->expires_at->isFuture();
    }

    /**
     * @phpstan-assert-if-true Carbon $this->confirmed_at
     */
    public function isConfirmed(): bool
    {
        return $this->confirmed_at !== null;
    }

    // A token bound to a key the application holds (DPoP) is useless without the key.
    public function isBound(): bool
    {
        return $this->dpop_jkt !== null;
    }

    // A browser session can do anything its user can. A token can do what it was issued for.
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

    /**
     * @return BelongsTo<User, $this>
     */
    public function impersonator(): BelongsTo
    {
        return $this->belongsTo(AuthConfig::userModel(), 'impersonator_id');
    }

    public function isFor(User $user): bool
    {
        return $this->user_id === $user->getKey();
    }

    // Laravel reads UseFactory from the class itself, never its parent, so an application's own version would have no factory.
    /**
     * @return DeviceSessionFactory
     */
    protected static function newFactory(): Factory
    {
        return static::getUseFactoryAttribute() ?? DeviceSessionFactory::new();
    }

    /**
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function belongingTo(Builder $query, User $user): void
    {
        $query->where('user_id', $user->getKey());
    }

    /**
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function withSessionId(Builder $query, string $sessionId): void
    {
        $query->where('session_id', $sessionId);
    }
}
