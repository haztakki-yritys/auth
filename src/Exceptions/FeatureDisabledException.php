<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use Haztakki\Auth\Enums\Feature;
use LogicException;

class FeatureDisabledException extends LogicException
{
    public static function for(Feature $feature): self
    {
        return new self(sprintf('The [%s] feature is switched off in [haztakki-auth.features].', $feature->value));
    }
}
