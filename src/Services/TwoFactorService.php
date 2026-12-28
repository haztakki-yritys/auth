<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use BaconQrCode\Renderer\Color\Rgb;
use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\RendererStyle\Fill;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\TwoFactorChange;
use Haztakki\Auth\Events\TwoFactorDisabled;
use Haztakki\Auth\Events\TwoFactorEnabled;
use Haztakki\Auth\Events\TwoFactorRecoveryCodesRegenerated;
use Haztakki\Auth\Events\TwoFactorRecoveryCodeUsed;
use Haztakki\Auth\Events\TwoFactorResetCancelled;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\Strings;
use Haztakki\Auth\Support\TwoFactorResetWindow;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Str;
use LogicException;
use PragmaRX\Google2FA\Google2FA;

class TwoFactorService
{
    public function __construct(
        protected Google2FA $google2fa,
        protected ThrottleService $throttleService,
        protected TrustedDeviceService $trustedDeviceService,
        protected ConfirmationSessionService $confirmationSessionService,
    ) {}

    public function isEnabledFor(User $user): bool
    {
        return Feature::TwoFactor->isEnabled() && $this->hasSecret($user) && $user->hasConfirmedTwoFactor();
    }

    public function enable(User $user, bool $force = false): void
    {
        Feature::TwoFactor->ensureEnabled();

        $this->ensureNotConfirmed($user, 'Two-factor authentication is already on. Turn it off with disable() before setting it up again.');

        $this->confirmationSessionService->ensureConfirmed($user, 'code', 'haztakki-auth::identity_confirmation.required_before.setting_up_two_factor');

        if (! $force && $this->setupSecret($user) !== null) {
            return;
        }

        $user->forceFill([
            'two_factor_secret' => Crypt::encryptString($this->google2fa->generateSecretKey()),
            'two_factor_recovery_codes' => null,
            'two_factor_confirmed_at' => null,
        ])
            ->save();

        $this->keepSetup($user);

        $this->forgetResetRequest($user);
    }

    public function confirm(User $user, string $code): void
    {
        Feature::TwoFactor->ensureEnabled();

        $this->ensureNotConfirmed($user, 'Two-factor authentication is already on.');

        $this->throttle($user, 'code');

        if (! $this->codeIsValid($user, $code)) {
            throw Errors::codeIncorrect();
        }

        $user->forceFill([
            'two_factor_recovery_codes' => $this->freshRecoveryCodes(),
            'two_factor_confirmed_at' => Date::now(),
        ])
            ->save();

        $this->forgetSetup();

        $this->accepted($user);

        $this->confirmationSessionService->markConfirmed($user, ConfirmationMethod::TwoFactor);

        $user->notify(AuthConfig::notification('two_factor_changed', TwoFactorChange::Enabled));

        $this->trustedDeviceService->forgetOtherDevices($user);

        TwoFactorEnabled::dispatch($user);
    }

    public function disable(User $user): void
    {
        Feature::TwoFactor->ensureEnabled();

        if ($this->isEnabledFor($user)) {
            $this->confirmationSessionService->ensureConfirmedWithSecondFactor($user);
        }

        $this->turnOff($user);
    }

    public function forceDisable(User $user): void
    {
        Feature::TwoFactor->ensureEnabled();

        $this->turnOff($user);
    }

    public function verify(User $user, string $code): bool
    {
        return $this->check($user, 'code', fn (): bool => $this->codeIsValid($user, $code));
    }

    public function verifyCodeOrRecoveryCode(User $user, string $code): bool
    {
        return $this->check($user, 'code', fn (): bool => $this->codeIsValid($user, $code) || $this->recoveryCodeIsValid($user, $code));
    }

    /**
     * @internal
     */
    public function forgetResetRequest(User $user): void
    {
        if (! $user->hasRequestedTwoFactorReset()) {
            return;
        }

        $wasPending = TwoFactorResetWindow::isPending($user);

        $user->forceFill([
            'two_factor_reset_requested_at' => null,
        ])
            ->save();

        if ($wasPending) {
            TwoFactorResetCancelled::dispatch($user);
        }
    }

    public function verifyRecoveryCode(User $user, string $code): bool
    {
        return $this->check($user, 'recovery_code', fn (): bool => $this->recoveryCodeIsValid($user, $code));
    }

    /**
     * @return list<string>
     */
    public function recoveryCodes(User $user): array
    {
        Feature::TwoFactor->ensureEnabled();

        if ($this->isEnabledFor($user)) {
            $this->confirmationSessionService->ensureConfirmedWithSecondFactor($user);
        }

        return $this->storedRecoveryCodes($user);
    }

    public function regenerateRecoveryCodes(User $user): void
    {
        Feature::TwoFactor->ensureEnabled();

        $this->ensureIsEnabledFor($user);

        $this->confirmationSessionService->ensureConfirmedWithSecondFactor($user);

        $this->replaceRecoveryCodes($user);

        TwoFactorRecoveryCodesRegenerated::dispatch($user);
    }

    public function secret(User $user): ?string
    {
        Feature::TwoFactor->ensureEnabled();

        return $user->hasConfirmedTwoFactor() ? null : $this->setupSecret($user);
    }

    public function qrCodeSvg(User $user): string
    {
        Feature::TwoFactor->ensureEnabled();

        $url = $this->qrCodeUrl($user);

        if ($url === '') {
            return '';
        }

        return $this->qrCodeWriter()->writeString($url)
            |> $this->withoutXmlDeclaration(...);
    }

    public function qrCodeUrl(User $user): string
    {
        Feature::TwoFactor->ensureEnabled();

        $secret = $this->secret($user);

        if ($secret === null) {
            return '';
        }

        return $this->google2fa->getQRCodeUrl(
            AuthConfig::twoFactorIssuer(),
            $user->email ?? $user->name,
            $secret,
        );
    }

    /**
     * @internal
     */
    public function forgetUnconfirmed(User $user): void
    {
        if ($this->hasSecret($user) && ! $user->hasConfirmedTwoFactor()) {
            $this->clearTwoFactorData($user);
        }
    }

    /**
     * @internal
     */
    public function secondFactorProven(User $user): void
    {
        $this->forgetResetRequest($user);

        if ($user->wasPasswordResetByEmail()) {
            $user->forceFill([
                'password_reset_at' => null,
            ])
                ->save();
        }
    }

    /**
     * @internal
     */
    public function replaceRecoveryCodes(User $user): void
    {
        $user->forceFill([
            'two_factor_recovery_codes' => $this->freshRecoveryCodes(),
        ])
            ->save();
    }

    /**
     * @internal
     */
    public function remove(User $user): void
    {
        $this->clearTwoFactorData($user);

        $this->trustedDeviceService->forgetAllDevices($user);
    }

    protected function ensureNotConfirmed(User $user, string $message): void
    {
        if ($user->hasConfirmedTwoFactor()) {
            throw new LogicException($message);
        }
    }

    protected function ensureIsEnabledFor(User $user): void
    {
        if (! $this->isEnabledFor($user)) {
            throw new LogicException('Two-factor authentication is off, so there are no recovery codes to regenerate.');
        }
    }

    protected function turnOff(User $user): void
    {
        if (! $user->hasTwoFactorData()) {
            return;
        }

        $wasEnabled = $this->isEnabledFor($user);

        $this->clearTwoFactorData($user);

        if ($wasEnabled) {
            $user->notify(AuthConfig::notification('two_factor_changed', TwoFactorChange::Disabled));

            $this->trustedDeviceService->forgetAllDevices($user);

            TwoFactorDisabled::dispatch($user);
        }
    }

    protected function recoveryCodeIsValid(User $user, string $code): bool
    {
        return $user->getConnection()->transaction(function () use ($user, $code): bool {
            $this->reloadRecoveryCodesForUpdate($user);

            $codes = $this->storedRecoveryCodes($user);

            $match = $this->matchingRecoveryCode($codes, $code);

            if ($match === null) {
                return false;
            }

            $this->useRecoveryCode($user, $codes, $match);

            return true;
        });
    }

    /**
     * @phpstan-assert-if-true non-empty-string $user->two_factor_secret
     */
    protected function hasSecret(User $user): bool
    {
        return Strings::filled($user->two_factor_secret) !== null;
    }

    protected function setupSecret(User $user): ?string
    {
        if (! $this->hasSecret($user) || $this->keptSetup() !== $this->setupFingerprint($user)) {
            return null;
        }

        return Crypt::decryptString($user->two_factor_secret);
    }

    protected function activeSecret(User $user): ?string
    {
        if (! $user->hasConfirmedTwoFactor()) {
            return $this->setupSecret($user);
        }

        return $this->hasSecret($user) ? Crypt::decryptString($user->two_factor_secret) : null;
    }

    /**
     * @return list<string>
     */
    protected function storedRecoveryCodes(User $user): array
    {
        $stored = Strings::filled($user->two_factor_recovery_codes);

        return $stored === null ? [] : $this->decryptRecoveryCodes($stored);
    }

    /**
     * @param  list<string>  $codes
     */
    protected function encryptRecoveryCodes(array $codes): string
    {
        return Crypt::encryptString(json_encode($codes, JSON_THROW_ON_ERROR));
    }

    protected function freshRecoveryCodes(): string
    {
        return $this->encryptRecoveryCodes(array_map($this->freshRecoveryCode(...), range(1, AuthConfig::integer('two_factor.recovery_code_count'))));
    }

    protected function freshRecoveryCode(): string
    {
        $length = AuthConfig::integer('two_factor.recovery_code_length');

        return Str::random($length).'-'.Str::random($length);
    }

    // Only the browser or application that started setting two-factor up can finish it. A browser remembers in its
    // session, and an application on its token's row, for as long as a session would last, as it has none.
    protected function keepSetup(User $user): void
    {
        $device = $this->tokenDevice();

        if ($device instanceof DeviceSession) {
            $device->forceFill([
                'two_factor_setup' => $this->setupFingerprint($user),
                'two_factor_setup_at' => Date::now(),
            ])
                ->save();

            return;
        }

        Session::put($this->setupKey(), $this->setupFingerprint($user));
    }

    protected function keptSetup(): mixed
    {
        $device = $this->tokenDevice();

        if (! $device instanceof DeviceSession) {
            return Session::get($this->setupKey());
        }

        return $device->two_factor_setup_at?->isAfter(Date::now()->subMinutes(AuthConfig::sessionLifetimeInMinutes()))
            ? $device->two_factor_setup
            : null;
    }

    protected function forgetSetup(): void
    {
        $device = $this->tokenDevice();

        if ($device instanceof DeviceSession) {
            $device->forceFill(['two_factor_setup' => null, 'two_factor_setup_at' => null])->save();

            return;
        }

        Session::forget($this->setupKey());
    }

    protected function tokenDevice(): ?DeviceSession
    {
        return CurrentDevice::isToken() ? CurrentDevice::token() : null;
    }

    protected function setupFingerprint(User $user): string
    {
        return hash_hmac('sha256', (string) $user->two_factor_secret, Config::string('app.key'));
    }

    protected function codeIsValid(User $user, string $code): bool
    {
        $secret = $this->activeSecret($user);

        if ($secret === null || $code === '') {
            return false;
        }

        $timestamp = $this->google2fa->verifyKeyNewer($secret, $code, $this->lastUsedTimestamp($user));

        return is_int($timestamp) && $this->claimTimestamp($user, $timestamp);
    }

    protected function accepted(User $user): void
    {
        $this->clearThrottle($user);

        $this->secondFactorProven($user);
    }

    /**
     * @param  callable(): bool  $isValid
     */
    protected function check(User $user, string $field, callable $isValid): bool
    {
        Feature::TwoFactor->ensureEnabled();

        if (! $this->isEnabledFor($user)) {
            return false;
        }

        $this->throttle($user, $field);

        $valid = $isValid();

        if ($valid) {
            $this->accepted($user);
        }

        return $valid;
    }

    protected function throttle(User $user, string $field): void
    {
        $this->throttleService->hitAll($this->limiters($user), $field);
    }

    protected function clearThrottle(User $user): void
    {
        $this->throttleService->clearAll($this->limiters($user));
    }

    /**
     * @return array<string, string>
     */
    protected function limiters(User $user): array
    {
        return [
            'two_factor' => $user->getKey().'|'.RequestDetails::throttleAddress(Request::ip()),
            'two_factor_account' => (string) $user->getKey(),
            'two_factor_account_daily' => (string) $user->getKey(),
        ];
    }

    protected function usedCodesKey(User $user): string
    {
        return AuthConfig::string('two_factor.cache_prefix').'.used.'.$user->getKey().'.'.substr($this->setupFingerprint($user), 0, $this->usedCodesFingerprintLength());
    }

    protected function usedCodesLifetimeInSeconds(): int
    {
        return (int) $this->google2fa->getKeyRegeneration() * ((int) $this->google2fa->getWindow() * 2 + 2);
    }

    protected function clearTwoFactorData(User $user): void
    {
        $user->forceFill([
            'two_factor_secret' => null,
            'two_factor_recovery_codes' => null,
            'two_factor_confirmed_at' => null,
        ])
            ->save();

        $this->forgetResetRequest($user);
    }

    /**
     * @param  list<string>  $codes
     */
    protected function useRecoveryCode(User $user, array $codes, string $code): void
    {
        $remainingCodes = array_values(array_diff($codes, [
            $code,
        ]));

        $user->forceFill([
            'two_factor_recovery_codes' => $this->encryptRecoveryCodes($remainingCodes),
        ])
            ->save();

        TwoFactorRecoveryCodeUsed::dispatch($user, count($remainingCodes));
    }

    /**
     * @return list<string>
     */
    protected function decryptRecoveryCodes(string $stored): array
    {
        $decoded = json_decode(Crypt::decryptString($stored), true);

        if (! is_array($decoded)) {
            return [];
        }

        return array_values(array_filter($decoded, fn (mixed $code): bool => Strings::filled($code) !== null));
    }

    protected function qrCodeWriter(): Writer
    {
        return new Writer(new ImageRenderer(
            new RendererStyle(AuthConfig::integer('two_factor.qr_code.size_in_pixels'), $this->qrCodeMargin(), null, null, Fill::uniformColor(
                $this->qrCodeColour('background'),
                $this->qrCodeColour('foreground'),
            )),
            new SvgImageBackEnd,
        ));
    }

    protected function qrCodeColour(string $layer): Rgb
    {
        [$red, $green, $blue] = array_map(intval(...), AuthConfig::array('two_factor.qr_code.'.$layer));

        return new Rgb($red, $green, $blue);
    }

    protected function withoutXmlDeclaration(string $svg): string
    {
        $offset = strpos($svg, "\n");

        return $offset === false ? trim($svg) : trim(substr($svg, $offset + 1));
    }

    protected function lastUsedTimestamp(User $user): int
    {
        $timestamp = Cache::get($this->usedCodesKey($user));

        return is_int($timestamp) ? $timestamp : 0;
    }

    protected function claimTimestamp(User $user, int $timestamp): bool
    {
        if (! Cache::add($this->usedCodesKey($user).'.'.$timestamp, true, $this->usedCodesLifetimeInSeconds())) {
            return false;
        }

        Cache::put($this->usedCodesKey($user), max($timestamp, $this->lastUsedTimestamp($user)), $this->usedCodesLifetimeInSeconds());

        return true;
    }

    protected function reloadRecoveryCodesForUpdate(User $user): void
    {
        $stored = $user->newQuery()
            ->whereKey($user->getKey())
            ->lockForUpdate()
            ->value('two_factor_recovery_codes');

        $user->setAttribute('two_factor_recovery_codes', $stored);

        $user->syncOriginalAttribute('two_factor_recovery_codes');
    }

    /**
     * @param  list<string>  $codes
     */
    protected function matchingRecoveryCode(array $codes, string $code): ?string
    {
        if ($code === '') {
            return null;
        }

        return Arr::first($codes, fn (string $stored): bool => hash_equals($stored, $code));
    }

    protected function setupKey(): string
    {
        return 'haztakki-auth.two_factor_setup';
    }

    protected function usedCodesFingerprintLength(): int
    {
        return 16;
    }

    protected function qrCodeMargin(): int
    {
        return 0;
    }
}
