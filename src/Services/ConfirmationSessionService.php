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
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Session;
use LogicException;

// A browser keeps its confirmation in its session, and an application keeps it on
// its token's row, so confirming in one application never counts for another.
/**
 * @internal
 */
class ConfirmationSessionService
{
    public function __construct(protected ThrottleService $throttleService) {}

    public function isConfirmed(User $user): bool
    {
        $device = $this->tokenDevice();

        if ($device instanceof DeviceSession) {
            return $this->tokenConfirmation($device, $user) !== null;
        }

        $confirmedAt = Session::get($this->laravelConfirmationKey());

        if (! is_int($confirmedAt) || ! $this->isRecent($confirmedAt)) {
            return false;
        }

        $confirmed = Session::get($this->confirmationKey());

        return is_array($confirmed) ? ($confirmed['user'] ?? null) === (string) $user->getKey() : $user->is(CurrentGuard::user());
    }

    public function isConfirmedWithSecondFactor(User $user, bool $allowsTrustedDevice = true): bool
    {
        if (in_array($this->confirmation($user)['method'] ?? null, [ConfirmationMethod::TwoFactor->value, ConfirmationMethod::Passkey->value], true)) {
            return true;
        }

        return $allowsTrustedDevice && $this->trustedDeviceCounts($user) && $this->isConfirmed($user);
    }

    // The trusted device stands in for the code only, so the person still confirms with something else. After a password
    // reset by email it doesn't, as whoever holds the device may have its inbox open too.
    public function trustedDeviceCounts(User $user): bool
    {
        return AuthConfig::boolean('trusted_devices.counts_as_second_factor')
            && ! $user->wasPasswordResetByEmail()
            && ! App::make(ImpersonationService::class)->isImpersonating()
            && App::make(TrustedDeviceService::class)->isTrusted($user, Request::instance());
    }

    public function ensureConfirmed(User $user, string $field, string $key): void
    {
        if (! $this->isConfirmed($user)) {
            throw Errors::on($field, $key);
        }
    }

    public function ensureConfirmedWithSecondFactor(User $user): void
    {
        if (! $this->isConfirmedWithSecondFactor($user)) {
            throw Errors::on('code', 'haztakki-auth::identity_confirmation.second_factor_required');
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
            $this->laravelConfirmationKey(),
            $this->confirmationKey(),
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

            Session::put($this->confirmationKey(), ['method' => $method->value, 'at' => Date::now()->getTimestamp(), 'user' => (string) $user->getKey()]);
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

        $confirmed = Session::get($this->confirmationKey());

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
        if (! $device->isFor($user) || ! $device->isConfirmed() || ! $device->confirmed_method instanceof ConfirmationMethod || ! $this->isRecent($device->confirmed_at->getTimestamp())) {
            return null;
        }

        return ['method' => $device->confirmed_method->value, 'at' => $device->confirmed_at->getTimestamp(), 'user' => (string) $user->getKey()];
    }

    protected function isRecent(int $timestamp): bool
    {
        $timeout = Config::get('auth.password_timeout');

        return Date::now()->getTimestamp() - $timestamp <= (is_numeric($timeout) ? (int) $timeout : $this->defaultTimeoutInSeconds());
    }

    // A browser's request that also carries a token keeps its confirmation in its session.
    protected function tokenDevice(): ?DeviceSession
    {
        return CurrentDevice::isToken() ? CurrentDevice::token() : null;
    }

    protected function confirmationKey(): string
    {
        return 'haztakki-auth.confirmation';
    }

    protected function laravelConfirmationKey(): string
    {
        return 'auth.password_confirmed_at';
    }

    // Laravel's own default for auth.password_timeout.
    protected function defaultTimeoutInSeconds(): int
    {
        return 10800;
    }
}
