<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use InvalidArgumentException;

class UnknownSocialProviderException extends InvalidArgumentException
{
    public static function named(string $name): self
    {
        return new self(sprintf('No provider is registered as [%s] in [haztakki-auth.social.providers].', $name));
    }
}
