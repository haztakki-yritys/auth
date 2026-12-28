<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers\Concerns;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Illuminate\Database\Eloquent\ModelNotFoundException;

trait FindsUserByIdentifier
{
    protected function findUser(string $identifier): User
    {
        $model = AuthConfig::userModel();

        $user = $model::findByIdentifier($identifier);

        if (! $user instanceof User) {
            throw (new ModelNotFoundException)->setModel($model, [$identifier]);
        }

        return $user;
    }
}
