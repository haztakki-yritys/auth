<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Illuminate\Support\Facades\Request;

/**
 * @internal
 */
class SignInRequest
{
    protected const string REFUSED_RECALL = 'haztakki-auth.refused-recall';

    protected const string FRESH_SIGN_IN = 'haztakki-auth.fresh-sign-in';

    protected const string REMEMBER_CHOICE = 'haztakki-auth.remember-choice';

    public static function chooseRemember(?string $choice): void
    {
        Request::instance()->attributes->set(static::REMEMBER_CHOICE, $choice);
    }

    public static function takeRememberChoice(): ?string
    {
        $choice = Request::instance()->attributes->get(static::REMEMBER_CHOICE);

        Request::instance()->attributes->remove(static::REMEMBER_CHOICE);

        return is_string($choice) ? $choice : null;
    }

    // A recall happens once per request, so a sign-in after a refused one is a fresh sign-in.
    public static function startSignIn(): bool
    {
        $afterRefusedRecall = static::refusedRecall();

        Request::instance()->attributes->remove(static::REFUSED_RECALL);
        Request::instance()->attributes->set(static::FRESH_SIGN_IN, $afterRefusedRecall);

        return $afterRefusedRecall;
    }

    public static function refuseRecall(): void
    {
        Request::instance()->attributes->set(static::REFUSED_RECALL, true);
    }

    public static function refusedRecall(): bool
    {
        return Request::instance()->attributes->get(static::REFUSED_RECALL) === true;
    }

    public static function isFreshSignIn(): bool
    {
        return Request::instance()->attributes->get(static::FRESH_SIGN_IN) === true;
    }
}
