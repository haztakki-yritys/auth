<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use LogicException;

class UnsupportedSocialFlowException extends LogicException
{
    public static function redirect(string $provider): self
    {
        return new self(sprintf('The [%s] provider has no sign-in by redirect.', $provider));
    }

    public static function token(string $provider): self
    {
        return new self(sprintf('The [%s] provider has no sign-in with a token.', $provider));
    }
}
