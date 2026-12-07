<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Events\IdentityConfirmed;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Errors;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Session;

/**
 * @internal
 */
class ConfirmationSession
{
    protected const string CONFIRMATION_KEY = 'haztakki-auth.confirmation';

    protected const string LARAVEL_CONFIRMATION_KEY = 'auth.password_confirmed_at';

    public function __construct(protected ThrottleService $throttleService) {}

    public function isConfirmed(User $user): bool
    {
        $confirmedAt = Session::get(static::LARAVEL_CONFIRMATION_KEY);

        if (! is_int($confirmedAt) || ! $this->isRecent($confirmedAt)) {
            return false;
        }

        $confirmed = Session::get(static::CONFIRMATION_KEY);

        return is_array($confirmed) ? ($confirmed['user'] ?? null) === (string) $user->getKey() : $user->is(Auth::user());
    }

    public function isConfirmedWithSecondFactor(User $user): bool
    {
        return in_array($this->confirmation($user)['method'] ?? null, [ConfirmationMethod::TwoFactor->value, ConfirmationMethod::Passkey->value], true);
    }

    public function ensureConfirmed(User $user, string $field, string $message): void
    {
        if (! $this->isConfirmed($user)) {
            throw Errors::on($field, $message);
        }
    }

    public function ensureConfirmedWithSecondFactor(User $user): void
    {
        if (! $this->isConfirmedWithSecondFactor($user)) {
            throw Errors::on('code', 'Confirm it\'s you with a code from your authenticator app, a recovery code or a passkey first.');
        }
    }

    public function forget(): void
    {
        Session::forget([
            static::LARAVEL_CONFIRMATION_KEY,
            static::CONFIRMATION_KEY,
        ]);
    }

    public function markConfirmed(User $user, ConfirmationMethod $method): void
    {
        $this->throttleService->clearAll($this->limiters($user));

        Session::passwordConfirmed();
        Session::put(static::CONFIRMATION_KEY, ['method' => $method->value, 'at' => Date::now()->getTimestamp(), 'user' => (string) $user->getKey()]);

        IdentityConfirmed::dispatch($user, $method);
    }

    /**
     * @return array<string, string>
     */
    public function limiters(User $user): array
    {
        return [
            'identity_confirmations' => (string) $user->getKey(),
            'identity_confirmations_daily' => (string) $user->getKey(),
        ];
    }

    /**
     * @return array{method: string, at: int, user: string}|null
     */
    protected function confirmation(User $user): ?array
    {
        $confirmed = Session::get(static::CONFIRMATION_KEY);

        if (! is_array($confirmed) || ($confirmed['user'] ?? null) !== (string) $user->getKey() || ! is_string($confirmed['method'] ?? null) || ! is_int($confirmed['at'] ?? null) || ! $this->isRecent($confirmed['at'])) {
            return null;
        }

        return $confirmed;
    }

    protected function isRecent(int $timestamp): bool
    {
        $timeout = Config::get('auth.password_timeout');

        return Date::now()->getTimestamp() - $timestamp <= (is_numeric($timeout) ? (int) $timeout : 10800);
    }
}
