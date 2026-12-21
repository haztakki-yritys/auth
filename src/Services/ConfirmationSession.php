<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Events\IdentityConfirmed;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\Errors;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Session;
use LogicException;

/**
 * Whether the person proved it's them recently: in the session for a browser, on the token's
 * own row for an application, so confirming in one application never counts for another.
 *
 * @internal
 */
class ConfirmationSession
{
    protected const string CONFIRMATION_KEY = 'haztakki-auth.confirmation';

    protected const string LARAVEL_CONFIRMATION_KEY = 'auth.password_confirmed_at';

    public function __construct(protected ThrottleService $throttleService) {}

    public function isConfirmed(User $user): bool
    {
        $device = $this->tokenDevice();

        if ($device instanceof DeviceSession) {
            return $this->tokenConfirmation($device, $user) !== null;
        }

        $confirmedAt = Session::get(static::LARAVEL_CONFIRMATION_KEY);

        if (! is_int($confirmedAt) || ! $this->isRecent($confirmedAt)) {
            return false;
        }

        $confirmed = Session::get(static::CONFIRMATION_KEY);

        return is_array($confirmed) ? ($confirmed['user'] ?? null) === (string) $user->getKey() : $user->is(CurrentGuard::user());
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
            throw Errors::on('code', 'Confirm it\'s you with a code from your authenticator app, a recovery code, or a passkey first.');
        }
    }

    public function forget(): void
    {
        $device = $this->tokenDevice();

        if ($device instanceof DeviceSession) {
            // Written directly, as this copy of the row may be older than a confirmation made since.
            AuthConfig::deviceSessionModel()::query()
                ->whereKey($device->getKey())
                ->update(['confirmed_at' => null, 'confirmed_method' => null]);

            $device->forceFill(['confirmed_at' => null, 'confirmed_method' => null])->syncOriginal();

            return;
        }

        Session::forget([
            static::LARAVEL_CONFIRMATION_KEY,
            static::CONFIRMATION_KEY,
        ]);
    }

    public function markConfirmed(User $user, ConfirmationMethod $method): void
    {
        $this->throttleService->clearAll($this->limiters($user));

        $device = $this->tokenDevice();

        if ($device instanceof DeviceSession) {
            if (! $device->isFor($user)) {
                throw new LogicException('A token can only confirm the identity of the user it belongs to.');
            }

            $device->forceFill(['confirmed_at' => Date::now(), 'confirmed_method' => $method])->save();
        } else {
            Session::passwordConfirmed();
            Session::put(static::CONFIRMATION_KEY, ['method' => $method->value, 'at' => Date::now()->getTimestamp(), 'user' => (string) $user->getKey()]);
        }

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
        $device = $this->tokenDevice();

        if ($device instanceof DeviceSession) {
            return $this->tokenConfirmation($device, $user);
        }

        $confirmed = Session::get(static::CONFIRMATION_KEY);

        if (! is_array($confirmed) || ($confirmed['user'] ?? null) !== (string) $user->getKey() || ! is_string($confirmed['method'] ?? null) || ! is_int($confirmed['at'] ?? null) || ! $this->isRecent($confirmed['at'])) {
            return null;
        }

        return $confirmed;
    }

    /**
     * @return array{method: string, at: int, user: string}|null
     */
    protected function tokenConfirmation(DeviceSession $device, User $user): ?array
    {
        if (! $device->isFor($user) || $device->confirmed_at === null || ! $device->confirmed_method instanceof ConfirmationMethod || ! $this->isRecent($device->confirmed_at->getTimestamp())) {
            return null;
        }

        return ['method' => $device->confirmed_method->value, 'at' => $device->confirmed_at->getTimestamp(), 'user' => (string) $user->getKey()];
    }

    protected function isRecent(int $timestamp): bool
    {
        $timeout = Config::get('auth.password_timeout');

        return Date::now()->getTimestamp() - $timestamp <= (is_numeric($timeout) ? (int) $timeout : 10800);
    }

    // A browser's request that also carries a token keeps its confirmation in its session.
    protected function tokenDevice(): ?DeviceSession
    {
        return CurrentDevice::isToken() ? CurrentDevice::token() : null;
    }
}
