<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;

/**
 * @property int|string $id
 * @property int|string $user_id
 * @property string $email
 * @property Carbon $expires_at
 * @property bool $had_two_factor
 * @property Carbon|null $created_at
 * @property-read User|null $user
 */
#[Unguarded]
#[Hidden([
    'user_id',
])]
class ReclaimableEmail extends Model
{
    public const UPDATED_AT = null;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'expires_at' => 'datetime',
            'had_two_factor' => 'boolean',
        ];
    }

    public function getTable(): string
    {
        return $this->table ?? AuthConfig::table('reclaimable_emails');
    }

    /**
     * @return BelongsTo<User, $this>
     */
    public function user(): BelongsTo
    {
        return $this->belongsTo(AuthConfig::userModel(), 'user_id');
    }
}
