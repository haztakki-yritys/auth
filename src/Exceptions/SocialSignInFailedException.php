<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use Haztakki\Auth\Contracts\SocialProvider;
use Illuminate\Support\Facades\Lang;
use Illuminate\Validation\ValidationException;

class SocialSignInFailedException extends ValidationException
{
    public static function for(SocialProvider $provider): self
    {
        return static::withMessages([
            'provider' => Lang::get('haztakki-auth::social.failed', [
                'provider' => $provider->name(),
            ]),
        ]);
    }
}
