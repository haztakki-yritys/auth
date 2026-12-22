<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

/**
 * Another code asked for before the wait between codes is over.
 */
class CodeRecentlySentException extends TooManyAttemptsException
{
    public const string CODE = 'code_recently_sent';
}
