<?php

declare(strict_types=1);

namespace Haztakki\Auth\Contracts;

interface HasTimezonePreference
{
    public function preferredTimezone(): ?string;
}
