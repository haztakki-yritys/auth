<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums;

use Haztakki\Auth\AuthConfig;
use LogicException;

enum DpopMode: string
{
    case Required = 'required';
    case Optional = 'optional';
    case Off = 'off';

    public static function configured(): self
    {
        $value = AuthConfig::value('tokens.dpop');

        return (is_string($value) ? self::tryFrom($value) : null)
            ?? throw new LogicException('[haztakki-auth.tokens.dpop] must be "required", "optional", or "off".');
    }
}
