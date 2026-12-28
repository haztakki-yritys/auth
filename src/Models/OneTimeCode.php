<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Database\Factories\OneTimeCodeFactory;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Date;

/**
 * @property int|string $id
 * @property int|string|null $user_id
 * @property OneTimeCodePurpose $purpose
 * @property string|null $phone
 * @property string|null $email
 * @property string $code_hash
 * @property int $attempts
 * @property Carbon $expires_at
 * @property Carbon|null $consumed_at
 * @property-read User|null $user
 */
#[Unguarded]
#[Hidden([
    'code_hash',
    'user_id',
])]
class OneTimeCode extends Model
{
    /**
     * @use HasFactory<OneTimeCodeFactory>
     */
    use HasFactory;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'purpose' => OneTimeCodePurpose::class,
            'expires_at' => 'datetime',
            'consumed_at' => 'datetime',
        ];
    }

    public function getTable(): string
    {
        return $this->table ?? AuthConfig::table('one_time_codes');
    }

    /**
     * @return BelongsTo<User, $this>
     */
    public function user(): BelongsTo
    {
        return $this->belongsTo(AuthConfig::userModel(), 'user_id');
    }

    // Laravel reads UseFactory from the class itself, never its parent, so an application's own version would have no factory.
    /**
     * @return OneTimeCodeFactory
     */
    protected static function newFactory(): Factory
    {
        return static::getUseFactoryAttribute() ?? OneTimeCodeFactory::new();
    }

    /**
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function sentToPhone(Builder $query, string $phone): void
    {
        $query->where('phone', $phone);
    }

    /**
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function unexpired(Builder $query): void
    {
        $query->where('expires_at', '>', Date::now());
    }
}
