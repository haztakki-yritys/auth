<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\Enums\InvitationMethod;
use Haztakki\Auth\Services\ReclaimableEmailService;
use Haztakki\Auth\Support\Errors;
use Illuminate\Database\Eloquent\Attributes\Initialize;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

/**
 * @mixin Model
 */
trait HasAuthAttributes
{
    public static function normaliseEmail(string $email): string
    {
        return Str::lower(trim($email));
    }

    /**
     * @internal
     */
    public static function findByEmail(string $email): ?static
    {
        return static::query()
            ->where('email', static::normaliseEmail($email))
            ->first();
    }

    /**
     * @internal
     */
    public static function ensureEmailAvailable(string $email): void
    {
        if (static::emailIsInUse($email)) {
            throw Errors::emailInUse();
        }
    }

    /**
     * @internal
     */
    public static function emailIsInUse(string $email, Model|int|string|null $except = null): bool
    {
        $email = static::normaliseEmail($email);

        $except = $except instanceof Model ? $except->getKey() : $except;

        return static::query()
            ->where(fn (Builder $query): Builder => $query->where('email', $email)
                ->orWhereIn($query->getModel()->getQualifiedKeyName(), App::make(ReclaimableEmailService::class)->holders($email)))
            ->when($except !== null, fn (Builder $query): Builder => $query->whereKeyNot($except))
            ->exists();
    }

    /**
     * @internal
     */
    public function ownsVerifiedPhone(string $phone): bool
    {
        return $this->phone === $phone && $this->phone_verified_at !== null;
    }

    /**
     * @internal
     */
    public function fillVerifiedPhone(string $phone): static
    {
        return $this->forceFill([
            'phone' => $phone,
            'pending_phone' => null,
            'phone_verified_at' => Date::now(),
            'pending_phone_removal' => false,
        ]);
    }

    /**
     * @internal
     */
    public function fillVerifiedEmail(string $email): static
    {
        return $this->forceFill([
            'email' => $email,
            'pending_email' => null,
            'email_verified_at' => Date::now(),
        ]);
    }

    /**
     * @internal
     */
    public function fillWithoutPhone(): static
    {
        return $this->forceFill([
            'phone' => null,
            'pending_phone' => null,
            'phone_verified_at' => null,
            'pending_phone_removal' => false,
        ]);
    }

    #[Initialize]
    protected function initialiseAuthAttributes(): void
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
            'trusted_devices_token',
        ]);

        $this->mergeCasts([
            'email_verified_at' => 'datetime',
            'phone_verified_at' => 'datetime',
            'pending_email_reclaimable' => 'boolean',
            'pending_phone_removal' => 'boolean',
            'password' => 'hashed',
            'two_factor_confirmed_at' => 'datetime',
            'invited_at' => 'datetime',
            'invited_via' => InvitationMethod::class,
            'deletion_scheduled_at' => 'datetime',
            'two_factor_reset_requested_at' => 'datetime',
            'password_reset_at' => 'datetime',
        ]);

        $this->attributes['pending_phone_removal'] ??= false;
    }

    /**
     * @param  Builder<static>  $query
     */
    #[Scope]
    protected function withPhone(Builder $query, string $phone): void
    {
        $query->where('phone', $phone);
    }

    /**
     * @return Attribute<string|null, string|null>
     */
    protected function email(): Attribute
    {
        return Attribute::make(
            set: fn (?string $email): ?string => $email === null ? null : static::normaliseEmail($email),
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
