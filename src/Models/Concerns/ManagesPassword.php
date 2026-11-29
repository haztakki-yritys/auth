<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\Services\PasswordService;
use Illuminate\Support\Facades\App;

/**
 * Password changes for a signed-in person. They go through PasswordService,
 * so an app that binds its own service changes them here too.
 */
trait ManagesPassword
{
    /**
     * Saves the new password, signs every other device out and sends
     * the "password changed" email.
     */
    public function changePassword(string $password): void
    {
        App::make(PasswordService::class)->change($this, $password);
    }
}
