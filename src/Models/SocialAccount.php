<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;

/**
 * @property int $id
 * @property int $user_id
 * @property string $provider
 * @property string $provider_user_id
 * @property string|null $email
 * @property Carbon|null $email_verified_at
 * @property Carbon|null $created_at
 * @property Carbon|null $last_used_at
 * @property-read User|null $user
 */
#[Unguarded]
#[Hidden([
    'user_id',
    'provider_user_id',
])]
class SocialAccount extends Model
{
    use HasConfiguredIdentifier;

    public const UPDATED_AT = null;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'last_used_at' => 'datetime',
        ];
    }

    public function getTable(): string
    {
        return $this->table ?? AuthConfiguration::table('social_accounts');
    }

    /**
     * @return BelongsTo<User, $this>
     */
    public function user(): BelongsTo
    {
        return $this->belongsTo(AuthConfiguration::userModel(), 'user_id');
    }

    // Keys compare as strings, as a driver may return the column as either.
    public function isFor(User $user): bool
    {
        return (string) $this->user_id === (string) $user->getKey();
    }
}
