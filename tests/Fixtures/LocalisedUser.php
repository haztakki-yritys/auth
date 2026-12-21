<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures;

use Illuminate\Contracts\Translation\HasLocalePreference;

/**
 * A user whose language is known, as an application's would be from its own column.
 */
class LocalisedUser extends User implements HasLocalePreference
{
    public static ?string $locale = null;

    protected $table = 'users';

    public function preferredLocale(): ?string
    {
        return static::$locale;
    }
}
