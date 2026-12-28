<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use Illuminate\Support\Facades\Lang;
use RuntimeException;

class ImpersonationException extends RuntimeException
{
    public static function alreadyImpersonating(): self
    {
        return new self(Lang::get('haztakki-auth::impersonation.already_impersonating'));
    }

    public static function cannotImpersonateSelf(): self
    {
        return new self(Lang::get('haztakki-auth::impersonation.self'));
    }

    public static function stopFirst(): self
    {
        return new self(Lang::get('haztakki-auth::impersonation.stop_first'));
    }

    public static function notWithTokens(): self
    {
        return new self(Lang::get('haztakki-auth::impersonation.token'));
    }
}
