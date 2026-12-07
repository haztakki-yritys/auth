<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

/**
 * @internal
 */
class Strings
{
    public static function filled(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }
}
