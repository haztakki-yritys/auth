<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers\Concerns;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Illuminate\Database\Eloquent\ModelNotFoundException;

trait FindsUserBySqid
{
    protected function findUser(string $sqid): User
    {
        $model = AuthConfig::userModel();
        $key = $model::keyFromSqid($sqid);

        if ($key === null) {
            throw (new ModelNotFoundException)->setModel($model, [$sqid]);
        }

        return $model::query()->findOrFail($key);
    }
}
