<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures;

use Haztakki\Auth\Contracts\HasTimezonePreference;
use Illuminate\Contracts\Translation\HasLocalePreference;
use Illuminate\Database\Eloquent\Attributes\Table;

#[Table('users')]
class LocalisedUser extends User implements HasLocalePreference, HasTimezonePreference
{
    public static ?string $locale = null;

    public static ?string $timezone = null;

    // laravel/passkeys names the column after the class.
    public function getForeignKey(): string
    {
        return 'user_id';
    }

    public function preferredLocale(): ?string
    {
        return static::$locale;
    }

    public function preferredTimezone(): ?string
    {
        return static::$timezone;
    }
}
