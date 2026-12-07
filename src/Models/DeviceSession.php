<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Database\Factories\DeviceSessionFactory;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\UseFactory;
use Illuminate\Database\Eloquent\Attributes\WithoutTimestamps;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;

/**
 * @property int $id
 * @property string $uuid
 * @property int $user_id
 * @property string $session_id
 * @property string|null $ip_address
 * @property string|null $user_agent
 * @property int $last_activity
 * @property string|null $remember_choice
 * @property Carbon|null $remembered_until
 */
#[Fillable([
    'user_id',
    'session_id',
    'ip_address',
    'user_agent',
    'last_activity',
    'remember_choice',
    'remembered_until',
])]
#[Hidden([
    'session_id',
    'user_id',
])]
#[UseFactory(DeviceSessionFactory::class)]
#[WithoutTimestamps]
class DeviceSession extends Model
{
    use HasConfiguredIdentifier;

    /** @use HasFactory<DeviceSessionFactory> */
    use HasFactory;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'last_activity' => 'integer',
            'remembered_until' => 'datetime',
        ];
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
