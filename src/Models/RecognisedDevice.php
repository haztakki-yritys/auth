<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfiguration;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;

/**
 * @property int $id
 * @property int $user_id
 * @property string $device_id
 * @property string|null $ip_address
 * @property string|null $user_agent
 * @property string|null $country
 * @property Carbon|null $last_seen_at
 */
#[Unguarded]
#[Hidden([
    'device_id',
    'user_id',
])]
class RecognisedDevice extends Model
{
    public const UPDATED_AT = null;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'last_seen_at' => 'datetime',
        ];
    }

    public function getTable(): string
    {
        return $this->table ?? AuthConfiguration::table('recognised_devices');
    }

    /**
     * @return BelongsTo<User, $this>
     */
    public function user(): BelongsTo
    {
        return $this->belongsTo(AuthConfiguration::userModel(), 'user_id');
    }
}
