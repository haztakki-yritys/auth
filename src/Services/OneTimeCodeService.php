<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Sms\SendSms;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Timebox;
use Illuminate\Validation\ValidationException;

class OneTimeCodeService
{
    public function __construct(protected ThrottleService $throttleService) {}

    /**
     * The resend wait applies whether or not the number belongs to anyone,
     * so the answer never tells which numbers are registered.
     */
    public function sendLogin(string $phone): void
    {
        Feature::Phone->ensureEnabled();

        $this->throttleService->hit('one_time_code_requests', (string) Request::ip(), 'phone');
        $this->ensureNoRecentCode($phone, OneTimeCodePurpose::Login);

        App::make(Timebox::class)->call(fn () => $this->issueLoginCode($phone), AuthConfig::integer('sign_in.timebox'));
    }

    public function sendVerification(User $user, string $phone): void
    {
        Feature::Phone->ensureEnabled();

        $this->ensureNoRecentCode($phone, OneTimeCodePurpose::VerifyPhone);
        $this->issue($phone, OneTimeCodePurpose::VerifyPhone, $user);
    }

    public function sendRemoval(User $user, string $phone): void
    {
        Feature::Phone->ensureEnabled();

        $this->ensureNoRecentCode($phone, OneTimeCodePurpose::RemovePhone);
        $this->issue($phone, OneTimeCodePurpose::RemovePhone, $user);
    }

    /**
     * Pass the user when the code was sent for that user, so nobody else can
     * try it. Guesses are limited per number and IP address, so a stranger
     * guessing cannot lock the owner out. Every try is counted before the
     * code is compared, so tries sent at once cannot go past the limit,
     * and a code is used only once.
     */
    public function verify(string $phone, OneTimeCodePurpose $purpose, string $code, ?User $user = null): ?OneTimeCode
    {
        Feature::Phone->ensureEnabled();

        $throttleKey = $purpose->value . '|' . $phone . '|' . Request::ip();

        $this->throttleService->hit('one_time_code_checks', $throttleKey, 'code');

        $record = $this->latestUnusedCode($phone, $purpose, $user);

        if (! $record instanceof OneTimeCode || ! $this->claimAttempt($record)) {
            return null;
        }

        if (! hash_equals($record->code_hash, $this->hash($code)) || ! $this->consume($record)) {
            return null;
        }

        $this->throttleService->clear('one_time_code_checks', $throttleKey);

        return $record;
    }

    protected function issueLoginCode(string $phone): void
    {
        $user = $this->verifiedPhoneOwner($phone);

        if ($user instanceof User) {
            $this->issue($phone, OneTimeCodePurpose::Login, $user);
        }
    }

    /**
     * @return Builder<OneTimeCode>
     */
    protected function query(): Builder
    {
        return AuthConfig::oneTimeCodeModel()::query();
    }

    protected function verifiedPhoneOwner(string $phone): ?User
    {
        return AuthConfig::userModel()::query()
            ->where('phone', $phone)
            ->whereNotNull('phone_verified_at')
            ->first();
    }

    protected function issue(string $phone, OneTimeCodePurpose $purpose, User $user): void
    {
        $code = $this->generateCode();

        $this->storeCode($user, $phone, $purpose, $code);

        SendSms::dispatch($phone, $purpose->message([
            'code' => $code,
        ]));
    }

    protected function ensureNoRecentCode(string $phone, OneTimeCodePurpose $purpose): void
    {
        if (RateLimiter::hit($this->resendKey($phone, $purpose), $this->resendWaitInSeconds()) > 1) {
            throw ValidationException::withMessages([
                'phone' => Lang::get('Please wait a minute before requesting another code.'),
            ]);
        }

        $this->throttleService->hit('texts_per_number', $phone, 'phone');
    }

    protected function resendKey(string $phone, OneTimeCodePurpose $purpose): string
    {
        return AuthConfig::string('one_time_codes.cache_prefix') . '.' . $purpose->value . '.' . hash('sha256', $phone);
    }

    protected function resendWaitInSeconds(): int
    {
        return AuthConfig::integer('one_time_codes.resend_after');
    }

    protected function generateCode(): string
    {
        $digits = $this->digits();

        return (string) random_int(10 ** ($digits - 1), (10 ** $digits) - 1);
    }

    protected function digits(): int
    {
        return AuthConfig::integer('one_time_codes.digits');
    }

    protected function storeCode(User $user, string $phone, OneTimeCodePurpose $purpose, string $code): void
    {
        $this->query()
            ->create([
                'user_id' => $user->getKey(),
                'purpose' => $purpose,
                'phone' => $phone,
                'code_hash' => $this->hash($code),
                'attempts' => 0,
                'expires_at' => Date::now()->addMinutes($this->codeLifetimeInMinutes()),
            ]);
    }

    protected function codeLifetimeInMinutes(): int
    {
        return AuthConfig::integer('one_time_codes.expire');
    }

    /**
     * @return Builder<OneTimeCode>
     */
    protected function unusedCode(OneTimeCode $record): Builder
    {
        return $this->query()
            ->whereKey($record->getKey())
            ->whereNull('consumed_at');
    }

    protected function maxAttempts(): int
    {
        return AuthConfig::integer('one_time_codes.max_attempts');
    }

    private function hash(string $code): string
    {
        return hash_hmac('sha256', $code, Config::string('app.key'));
    }

    private function latestUnusedCode(string $phone, OneTimeCodePurpose $purpose, ?User $user): ?OneTimeCode
    {
        return $this->query()
            ->where('phone', $phone)
            ->where('purpose', $purpose)
            ->when($user instanceof User, fn (Builder $query): Builder => $query->where('user_id', $user?->getKey()))
            ->whereNull('consumed_at')
            ->latest('id')
            ->first();
    }

    private function claimAttempt(OneTimeCode $record): bool
    {
        return $this->unusedCode($record)
            ->where('attempts', '<', $this->maxAttempts())
            ->where('expires_at', '>', Date::now())
            ->increment('attempts') === 1;
    }

    private function consume(OneTimeCode $record): bool
    {
        $consumedAt = Date::now();

        $consumed = $this->unusedCode($record)
            ->update([
                'consumed_at' => $consumedAt,
            ]) === 1;

        if ($consumed) {
            $record->consumed_at = $consumedAt;
            $record->syncOriginalAttribute('consumed_at');
        }

        return $consumed;
    }
}
