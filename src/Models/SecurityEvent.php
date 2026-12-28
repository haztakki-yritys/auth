<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Database\Eloquent\Attributes\WithoutTimestamps;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;

/**
 * @property int|string $id
 * @property int|string $user_id
 * @property int|string|null $impersonator_id
 * @property int|string|null $actor_id
 * @property string $type
 * @property string|null $ip_address
 * @property string|null $user_agent
 * @property array<string, mixed>|null $details
 * @property Carbon $created_at
 */
#[Unguarded]
#[Hidden([
    'user_id',
    'impersonator_id',
    'actor_id',
])]
#[WithoutTimestamps]
class SecurityEvent extends Model
{
    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'details' => 'array',
            'created_at' => 'datetime',
        ];
    }

    public function getTable(): string
    {
        return $this->table ?? AuthConfig::table('security_events');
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

    // Whoever changed the account for its owner, such as an administrator, without signing in as them.
    /**
     * @return BelongsTo<User, $this>
     */
    public function actor(): BelongsTo
    {
        return $this->belongsTo(AuthConfig::userModel(), 'actor_id');
    }

    public function wasMadeBySomeoneElse(): bool
    {
        return $this->actor_id !== null;
    }

    public function wasImpersonated(): bool
    {
        return $this->impersonator_id !== null;
    }
}
