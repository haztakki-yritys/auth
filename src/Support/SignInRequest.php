<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Illuminate\Support\Facades\Request;

/**
 * @internal
 */
class SignInRequest
{
    public static function signInWith(?string $provider): void
    {
        Request::instance()->attributes->set(static::providerAttribute(), $provider);
    }

    public static function provider(): ?string
    {
        $provider = Request::instance()->attributes->get(static::providerAttribute());

        return is_string($provider) ? $provider : null;
    }

    public static function chooseRemember(?string $choice): void
    {
        Request::instance()->attributes->set(static::rememberChoiceAttribute(), $choice);
    }

    public static function takeRememberChoice(): ?string
    {
        $choice = Request::instance()->attributes->get(static::rememberChoiceAttribute());

        Request::instance()->attributes->remove(static::rememberChoiceAttribute());

        return is_string($choice) ? $choice : null;
    }

    // A recall happens once per request, so a sign-in after a refused one is a fresh sign-in.
    public static function startSignIn(): bool
    {
        $afterRefusedRecall = static::refusedRecall();

        Request::instance()->attributes->remove(static::refusedRecallAttribute());

        Request::instance()->attributes->set(static::freshSignInAttribute(), $afterRefusedRecall);

        return $afterRefusedRecall;
    }

    public static function refuseRecall(): void
    {
        Request::instance()->attributes->set(static::refusedRecallAttribute(), true);
    }

    public static function refusedRecall(): bool
    {
        return Request::instance()->attributes->get(static::refusedRecallAttribute()) === true;
    }

    public static function isFreshSignIn(): bool
    {
        return Request::instance()->attributes->get(static::freshSignInAttribute()) === true;
    }

    protected static function refusedRecallAttribute(): string
    {
        return 'haztakki-auth.refused-recall';
    }

    protected static function freshSignInAttribute(): string
    {
        return 'haztakki-auth.fresh-sign-in';
    }

    protected static function rememberChoiceAttribute(): string
    {
        return 'haztakki-auth.remember-choice';
    }

    protected static function providerAttribute(): string
    {
        return 'haztakki-auth.provider';
    }
}
