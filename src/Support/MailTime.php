<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;

/**
 * @internal
 */
class MailTime
{
    public static function format(CarbonInterface $time): string
    {
        return $time->copy()
            ->setTimezone(AuthConfig::mailTimezone())
            ->format('D j M Y, H:i T');
    }

    public static function date(CarbonInterface $time): string
    {
        return $time->copy()
            ->setTimezone(AuthConfig::mailTimezone())
            ->format('j F Y');
    }
}
