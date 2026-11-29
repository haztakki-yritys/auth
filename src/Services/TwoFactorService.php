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
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\TwoFactorChange;
use Haztakki\Auth\Models\User;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

class TwoFactorService
{
    public function __construct(
        protected Google2FA $google2fa,
        protected ThrottleService $throttleService,
    ) {}

    public function isEnabledFor(User $user): bool
    {
        return Feature::TwoFactor->isEnabled() && $this->hasSecret($user) && $user->hasConfirmedTwoFactor();
    }

    public function enable(User $user, bool $force = false): void
    {
        Feature::TwoFactor->ensureEnabled();

        if (! $force && $this->hasSecret($user)) {
            return;
        }

        $user->forceFill([
            'two_factor_secret' => Crypt::encryptString($this->google2fa->generateSecretKey()),
            'two_factor_recovery_codes' => $this->encryptRecoveryCodes($this->freshRecoveryCodes()),
            'two_factor_confirmed_at' => null,
        ])
            ->save();

        $this->forgetUsedCodes($user);
    }

    public function confirm(User $user, string $code): void
    {
        Feature::TwoFactor->ensureEnabled();

        if (! $this->codeIsValid($user, $code)) {
            throw ValidationException::withMessages([
                'code' => Lang::get('That authentication code is invalid.'),
            ]);
        }

        $user->forceFill([
            'two_factor_confirmed_at' => Date::now(),
        ])
            ->save();

        $user->notify(AuthConfig::notification('two_factor_changed', TwoFactorChange::Enabled));
    }

    public function disable(User $user): void
    {
        Feature::TwoFactor->ensureEnabled();

        if (! $user->hasTwoFactorData()) {
            return;
        }

        $wasEnabled = $this->isEnabledFor($user);

        $this->clearTwoFactorData($user);

        if ($wasEnabled) {
            $user->notify(AuthConfig::notification('two_factor_changed', TwoFactorChange::Disabled));
        }
    }

    public function verify(User $user, string $code): bool
    {
        Feature::TwoFactor->ensureEnabled();

        return $this->codeIsValid($user, $code);
    }

    /**
     * The codes are read again under a row lock, so two requests racing
     * with the same recovery code cannot both use it.
     */
    public function verifyRecoveryCode(User $user, string $code): bool
    {
        Feature::TwoFactor->ensureEnabled();

        $this->throttle($user, 'recovery_code');

        $used = DB::transaction(function () use ($user, $code): bool {
            $this->reloadRecoveryCodesForUpdate($user);

            $codes = $this->recoveryCodes($user);
            $match = $this->matchingRecoveryCode($codes, $code);

            if ($match === null) {
                return false;
            }

            $this->useRecoveryCode($user, $codes, $match);

            return true;
        });

        if ($used) {
            $this->clearThrottle($user);
        }

        return $used;
    }

    /**
     * @return list<string>
     */
    public function recoveryCodes(User $user): array
    {
        Feature::TwoFactor->ensureEnabled();

        $stored = $user->two_factor_recovery_codes;

        if (! is_string($stored) || $stored === '') {
            return [];
        }

        return $this->decryptRecoveryCodes($stored);
    }

    public function regenerateRecoveryCodes(User $user): void
    {
        Feature::TwoFactor->ensureEnabled();

        $user->forceFill([
            'two_factor_recovery_codes' => $this->encryptRecoveryCodes($this->freshRecoveryCodes()),
        ])
            ->save();
    }

    public function secret(User $user): ?string
    {
        Feature::TwoFactor->ensureEnabled();

        if (! $this->hasSecret($user)) {
            return null;
        }

        return Crypt::decryptString($user->two_factor_secret);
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
            $this->issuer(),
            $user->email,
            $secret,
        );
    }

    /**
     * Removes two-factor authentication without an email, when the
     * account is being taken back from someone else.
     */
    public function remove(User $user): void
    {
        $this->clearTwoFactorData($user);
    }

    /**
     * @phpstan-assert-if-true non-empty-string $user->two_factor_secret
     */
    protected function hasSecret(User $user): bool
    {
        return is_string($user->two_factor_secret) && $user->two_factor_secret !== '';
    }

    /**
     * @param  list<string>  $codes
     */
    protected function encryptRecoveryCodes(array $codes): string
    {
        return Crypt::encryptString(json_encode($codes, JSON_THROW_ON_ERROR));
    }

    /**
     * @return list<string>
     */
    protected function freshRecoveryCodes(): array
    {
        return array_map($this->freshRecoveryCode(...), range(1, AuthConfig::integer('two_factor.recovery_codes')));
    }

    protected function freshRecoveryCode(): string
    {
        $length = AuthConfig::integer('two_factor.recovery_code_length');

        return Str::random($length) . '-' . Str::random($length);
    }

    /**
     * A code is accepted once. Its time step must be newer than the
     * last one used, and claiming it is atomic, so a code seen over
     * someone's shoulder or sent twice at once cannot be replayed.
     */
    protected function codeIsValid(User $user, string $code): bool
    {
        $secret = $this->secret($user);

        if ($secret === null || $code === '') {
            return false;
        }

        $this->throttle($user, 'code');

        $timestamp = $this->google2fa->verifyKeyNewer($secret, $code, $this->lastUsedTimestamp($user));

        if (! is_int($timestamp) || ! $this->claimTimestamp($user, $timestamp)) {
            return false;
        }

        $this->clearThrottle($user);

        return true;
    }

    /**
     * Guesses are limited per account and IP address, so a stranger who knows
     * the password can't lock the owner out from elsewhere, and per account
     * overall, so spreading guesses across addresses doesn't help.
     */
    protected function throttle(User $user, string $field): void
    {
        $this->throttleService->hit('two_factor', $this->throttleKey($user), $field);
        $this->throttleService->hit('two_factor_account', (string) $user->getKey(), $field);
    }

    protected function clearThrottle(User $user): void
    {
        $this->throttleService->clear('two_factor', $this->throttleKey($user));
        $this->throttleService->clear('two_factor_account', (string) $user->getKey());
    }

    protected function throttleKey(User $user): string
    {
        return $user->getKey() . '|' . Request::ip();
    }

    protected function forgetUsedCodes(User $user): void
    {
        Cache::forget($this->usedCodesKey($user));
    }

    protected function usedCodesKey(User $user): string
    {
        return AuthConfig::string('two_factor.cache_prefix') . '.used.' . $user->getKey();
    }

    /**
     * Long enough to outlive every time step the window still accepts.
     */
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

        $this->forgetUsedCodes($user);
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

        return array_values(array_filter($decoded, fn (mixed $code): bool => is_string($code) && $code !== ''));
    }

    protected function qrCodeWriter(): Writer
    {
        return new Writer(new ImageRenderer(
            new RendererStyle(AuthConfig::integer('two_factor.qr_code.size'), 0, null, null, Fill::uniformColor(
                $this->qrCodeColour('background'),
                $this->qrCodeColour('foreground'),
            )),
            new SvgImageBackEnd,
        ));
    }

    protected function qrCodeColour(string $layer): Rgb
    {
        [$red, $green, $blue] = array_map(intval(...), AuthConfig::array('two_factor.qr_code.' . $layer));

        return new Rgb($red, $green, $blue);
    }

    protected function issuer(): string
    {
        return AuthConfig::nullableString('two_factor.issuer') ?? Config::string('app.name');
    }

    protected function withoutXmlDeclaration(string $svg): string
    {
        $offset = strpos($svg, "\n");

        return $offset === false ? trim($svg) : trim(substr($svg, $offset + 1));
    }

    private function lastUsedTimestamp(User $user): int
    {
        $timestamp = Cache::get($this->usedCodesKey($user));

        return is_int($timestamp) ? $timestamp : 0;
    }

    private function claimTimestamp(User $user, int $timestamp): bool
    {
        if (! Cache::add($this->usedCodesKey($user) . '.' . $timestamp, true, $this->usedCodesLifetimeInSeconds())) {
            return false;
        }

        Cache::put($this->usedCodesKey($user), max($timestamp, $this->lastUsedTimestamp($user)), $this->usedCodesLifetimeInSeconds());

        return true;
    }

    private function reloadRecoveryCodesForUpdate(User $user): void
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
    private function matchingRecoveryCode(array $codes, string $code): ?string
    {
        if ($code === '') {
            return null;
        }

        return Arr::first($codes, fn (string $stored): bool => hash_equals($stored, $code));
    }
}
