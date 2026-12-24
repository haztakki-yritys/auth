<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfiguration;
use Illuminate\Support\Str;
use Normalizer;

/**
 * @internal
 */
class EmailKey
{
    // Some database collations ignore accents and invisible characters, so attempts are counted the same way.
    public static function for(string $email): string
    {
        $email = (string) preg_replace('/[\p{Cf}\p{Mn}\p{Me}\p{Z}\x{034F}\x{FE00}-\x{FE0F}\x{E0000}-\x{E0FFF}]+/u', '', AuthConfiguration::userModel()::normaliseEmail(Normalizer::normalize($email, Normalizer::FORM_KD) ?: $email));

        return Str::transliterate($email);
    }
}
