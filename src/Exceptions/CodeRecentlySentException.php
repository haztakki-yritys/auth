<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

class CodeRecentlySentException extends TooManyAttemptsException
{
    public function errorCode(): string
    {
        return 'code_recently_sent';
    }
}
