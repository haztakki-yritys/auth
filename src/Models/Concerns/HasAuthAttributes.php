<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;

/**
 * Adds the package's fillable, hidden and cast attributes to whatever the
 * application's user model declares, rather than being replaced by its
 * own #[Hidden], #[Fillable] or casts(). Email addresses are always
 * stored in lowercase, so each address belongs to one account.
 *
 * @mixin Model
 */
trait HasAuthAttributes
{
    public static function normaliseEmail(string $email): string
    {
        return Str::lower(trim($email));
    }

    protected function initializeHasAuthAttributes(): void
    {
        $this->mergeFillable([
            'name',
            'email',
            'password',
        ]);

        $this->makeHidden([
            'password',
            'two_factor_secret',
            'two_factor_recovery_codes',
            'remember_token',
        ]);

        $this->mergeCasts([
            'email_verified_at' => 'datetime',
            'phone_verified_at' => 'datetime',
            'pending_phone_removal' => 'boolean',
            'password' => 'hashed',
            'two_factor_confirmed_at' => 'datetime',
        ]);

        $this->attributes['pending_phone_removal'] ??= false;
    }

    /**
     * @return Attribute<string, string>
     */
    protected function email(): Attribute
    {
        return Attribute::make(
            set: fn (string $email): string => static::normaliseEmail($email),
        );
    }

    /**
     * @return Attribute<string|null, string|null>
     */
    protected function pendingEmail(): Attribute
    {
        return Attribute::make(
            set: fn (?string $email): ?string => $email === null ? null : static::normaliseEmail($email),
        );
    }
}
