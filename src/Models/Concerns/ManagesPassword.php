<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\Services\PasswordService;
use Illuminate\Support\Facades\App;

trait ManagesPassword
{
    public function changePassword(string $password): void
    {
        App::make(PasswordService::class)->change($this, $password);
    }
}
