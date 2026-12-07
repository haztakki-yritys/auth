<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use Illuminate\Support\Facades\Lang;
use RuntimeException;

class ImpersonationException extends RuntimeException
{
    public static function alreadyImpersonating(): self
    {
        return new self(Lang::get('Stop impersonating before impersonating someone else.'));
    }

    public static function cannotImpersonateSelf(): self
    {
        return new self(Lang::get('Nobody can impersonate themselves.'));
    }
}
