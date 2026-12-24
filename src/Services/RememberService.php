<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\SignInRequest;
use Haztakki\Auth\Support\UserCookie;
use Illuminate\Auth\SessionGuard;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Session;

class RememberService
{
    public static function isChoice(mixed $value): bool
    {
        return is_string($value) && array_key_exists($value, AuthConfiguration::rememberChoices());
    }

    /**
     * @internal
     */
    public function resolve(bool|string|null $remember): ?string
    {
        if ($remember === null || $remember === false) {
            return null;
        }

        $choice = $remember === true ? AuthConfiguration::string('remember.default') : $remember;

        if (! static::isChoice($choice)) {
            throw Errors::on('remember', 'validation.in', ['attribute' => 'remember']);
        }

        return $choice;
    }

    /**
     * @internal
     */
    public function choose(?string $choice): void
    {
        SignInRequest::chooseRemember($choice);
    }

    /**
     * @internal
     */
    public function remember(User $user, SessionGuard $guard): void
    {
        $choice = SignInRequest::takeRememberChoice() ?? $this->resolve(true);

        $minutes = AuthConfiguration::rememberChoices()[$choice] ?? null;

        $until = $minutes === null
            ? null
            : Date::now()
                ->addMinutes($minutes)
                ->getTimestamp();

        $this->store($user, $guard, $choice, $until);
    }

    /**
     * @internal
     */
    public function recall(User $user, SessionGuard $guard, Request $request): bool
    {
        $remembered = $this->read($request, $user);

        if ($remembered === null || ! static::isChoice($remembered['choice'])) {
            return false;
        }

        if ($remembered['until'] === null) {
            $this->store($user, $guard, $remembered['choice'], null);

            return true;
        }

        Session::put($this->sessionKey(), $remembered);

        return true;
    }

    /**
     * @return array{choice: string, until: int|null}|null
     */
    public function current(): ?array
    {
        $remembered = Session::get($this->sessionKey());

        return $this->isRemembered($remembered) ? $remembered : null;
    }

    public function remainingMinutes(): ?int
    {
        $remembered = $this->current();

        if ($remembered === null) {
            return null;
        }

        return UserCookie::minutesUntil($remembered['until']);
    }

    /**
     * @internal
     */
    public function forget(): void
    {
        Session::forget($this->sessionKey());

        UserCookie::forget($this->cookieName());
    }

    /**
     * @internal
     */
    public function queueRecallerCookie(User $user, SessionGuard $guard, int $minutes): void
    {
        Cookie::queue(Cookie::make(
            $guard->getRecallerName(),
            $user->getAuthIdentifier().'|'.$user->getRememberToken().'|'.$guard->hashPasswordForCookie($user->getAuthPassword()),
            $minutes,
        ));
    }

    protected function store(User $user, SessionGuard $guard, string $choice, ?int $until): void
    {
        Session::put($this->sessionKey(), [
            'choice' => $choice,
            'until' => $until,
        ]);

        $this->queueRecallerCookie($user, $guard, UserCookie::minutesUntil($until));

        UserCookie::queue($this->cookieName(), $user, $until, [
            'choice' => $choice,
        ]);
    }

    /**
     * @return array{choice: string, until: int|null}|null
     */
    protected function read(Request $request, User $user): ?array
    {
        $value = UserCookie::read($request, $this->cookieName(), $user);

        return $this->isRemembered($value) ? $value : null;
    }

    /**
     * @phpstan-assert-if-true array{choice: string, until: int|null} $value
     */
    protected function isRemembered(mixed $value): bool
    {
        return is_array($value)
            && count($value) === 2
            && is_string($value['choice'] ?? null)
            && array_key_exists('until', $value)
            && ($value['until'] === null || is_int($value['until']));
    }

    protected function cookieName(): string
    {
        return AuthConfiguration::string('remember.cookie');
    }

    protected function sessionKey(): string
    {
        return 'haztakki-auth.remember';
    }
}
