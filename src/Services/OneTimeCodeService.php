<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Exceptions\CodeRecentlySentException;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Sms\SendSms;
use Haztakki\Auth\Support\EmailKey;
use Haztakki\Auth\Support\PhoneNumber;
use Haztakki\Auth\Support\RecipientLocale;
use Haztakki\Auth\Support\RequestDetails;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Timebox;

class OneTimeCodeService
{
    public function __construct(protected ThrottleService $throttleService) {}

    /**
     * @internal
     */
    public function sendSmsSignInCode(string $phone): void
    {
        Feature::Phone->ensureEnabled();

        PhoneNumber::ensureValid($phone);

        $this->throttleService->hit('one_time_code_requests', RequestDetails::throttleAddress(Request::ip()), 'phone');

        $this->ensureNoRecentSms($phone, OneTimeCodePurpose::SmsSignIn);

        App::make(Timebox::class)->call(function () use ($phone): void {
            $this->issueSmsSignInCode($phone);
        }, AuthConfiguration::integer('sign_in.timebox_in_microseconds'));
    }

    /**
     * @internal
     */
    public function sendVerification(User $user, string $phone): void
    {
        Feature::Phone->ensureEnabled();

        $this->ensureNoRecentSms($phone, OneTimeCodePurpose::VerifyPhone);

        $this->issueSms($phone, OneTimeCodePurpose::VerifyPhone, $user);
    }

    /**
     * @internal
     */
    public function sendRemoval(User $user, string $phone): void
    {
        Feature::Phone->ensureEnabled();

        $this->ensureNoRecentSms($phone, OneTimeCodePurpose::RemovePhone);

        $this->issueSms($phone, OneTimeCodePurpose::RemovePhone, $user);
    }

    /**
     * @internal
     */
    public function verifySms(string $phone, OneTimeCodePurpose $purpose, string $code, ?User $user = null): ?OneTimeCode
    {
        Feature::Phone->ensureEnabled();

        return $this->check('phone', $phone, $purpose, $code, $user);
    }

    /**
     * @internal
     */
    public function sendEmailSignInCode(string $email): void
    {
        Feature::EmailSignIn->ensureEnabled();

        $email = AuthConfiguration::userModel()::normaliseEmail($email);

        $this->throttleService->hit('one_time_code_requests', RequestDetails::throttleAddress(Request::ip()), 'email');

        $this->ensureNoRecentEmailCode($email, OneTimeCodePurpose::EmailSignIn);

        App::make(Timebox::class)->call(function () use ($email): void {
            $user = AuthConfiguration::userModel()::findByEmail($email);

            if ($user instanceof User && $user->hasVerifiedEmail()) {
                $this->issueEmail($user, OneTimeCodePurpose::EmailSignIn);
            }
        }, AuthConfiguration::integer('sign_in.timebox_in_microseconds'));
    }

    /**
     * @internal
     */
    public function sendNewDeviceCode(User $user): void
    {
        $this->ensureNoRecentEmailCode($user->email, OneTimeCodePurpose::NewDevice);

        $this->issueEmail($user, OneTimeCodePurpose::NewDevice);
    }

    /**
     * @internal
     */
    public function verifyEmail(string $email, OneTimeCodePurpose $purpose, string $code, ?User $user = null): ?OneTimeCode
    {
        return $this->check('email', AuthConfiguration::userModel()::normaliseEmail($email), $purpose, $code, $user);
    }

    /**
     * @internal
     */
    public function prune(): int
    {
        return $this->query()
            ->where(fn (Builder $query): Builder => $query
                ->where('expires_at', '<', Date::now()->subDay())
                ->orWhere('consumed_at', '<', Date::now()->subDay()))
            ->delete();
    }

    protected function issueEmail(User $user, OneTimeCodePurpose $purpose): void
    {
        $code = $this->generateCode();

        $this->storeCode($user, 'email', $user->email, $purpose, $code);

        $user->notify(AuthConfiguration::notification('sign_in_code', $purpose, $code));
    }

    protected function issueSmsSignInCode(string $phone): void
    {
        $user = $this->verifiedPhoneOwner($phone);

        if ($user instanceof User) {
            $this->issueSms($phone, OneTimeCodePurpose::SmsSignIn, $user);
        }
    }

    /**
     * @return Builder<OneTimeCode>
     */
    protected function query(): Builder
    {
        return AuthConfiguration::oneTimeCodeModel()::query();
    }

    protected function verifiedPhoneOwner(string $phone): ?User
    {
        $user = AuthConfiguration::userModel()::query()
            ->withPhone($phone)
            ->first();

        return $user?->ownsVerifiedPhone($phone) === true ? $user : null;
    }

    protected function issueSms(string $phone, OneTimeCodePurpose $purpose, User $user): void
    {
        $code = $this->generateCode();

        $this->storeCode($user, 'phone', $phone, $purpose, $code);

        SendSms::dispatch($phone, $purpose->message([
            'code' => $code,
        ], RecipientLocale::for($user)));
    }

    protected function ensureNoRecentSms(string $phone, OneTimeCodePurpose $purpose): void
    {
        $this->throttleService->hitSmsFromThisAddress();

        $this->ensureCanSend($phone, $purpose, 'phone', 'sms_per_number');
    }

    protected function ensureNoRecentEmailCode(string $email, OneTimeCodePurpose $purpose): void
    {
        $this->ensureCanSend(EmailKey::for($email), $purpose, 'email', 'email_codes_per_address');
    }

    protected function ensureCanSend(string $destination, OneTimeCodePurpose $purpose, string $field, string $dailyLimiter): void
    {
        $resendKey = $this->resendKey($destination, $purpose);

        if (RateLimiter::hit($resendKey, $this->resendWaitInSeconds()) > 1) {
            $seconds = max(1, RateLimiter::availableIn($resendKey));

            throw CodeRecentlySentException::after($seconds, $field, $this->waitMessage($seconds));
        }

        $this->throttleService->hit($dailyLimiter, $purpose->value.'|'.$destination, $field);
    }

    protected function resendKey(string $destination, OneTimeCodePurpose $purpose): string
    {
        return AuthConfiguration::string('one_time_codes.cache_prefix').'.'.$purpose->value.'.'.hash('sha256', $destination);
    }

    protected function waitMessage(int $seconds): string
    {
        return Lang::choice('haztakki-auth::one_time_codes.resend_wait', $seconds);
    }

    protected function resendWaitInSeconds(): int
    {
        return AuthConfiguration::integer('one_time_codes.resend_wait_in_seconds');
    }

    protected function generateCode(): string
    {
        $digits = $this->digits();

        return (string) random_int(10 ** ($digits - 1), (10 ** $digits) - 1);
    }

    protected function digits(): int
    {
        return AuthConfiguration::integer('one_time_codes.digits');
    }

    protected function storeCode(User $user, string $column, string $destination, OneTimeCodePurpose $purpose, string $code): void
    {
        $this->query()
            ->create([
                'user_id' => $user->getKey(),
                'purpose' => $purpose,
                $column => $destination,
                'code_hash' => $this->hash($code),
                'attempts' => 0,
                'expires_at' => Date::now()->addMinutes($this->codeLifetimeInMinutes()),
            ]);
    }

    protected function codeLifetimeInMinutes(): int
    {
        return AuthConfiguration::integer('one_time_codes.expiry_in_minutes');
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
        return AuthConfiguration::integer('one_time_codes.max_attempts');
    }

    protected function check(string $column, string $destination, OneTimeCodePurpose $purpose, string $code, ?User $user): ?OneTimeCode
    {
        $throttleKey = $purpose->value.'|'.$destination.'|'.RequestDetails::throttleAddress(Request::ip());

        $this->throttleService->hit('one_time_code_checks', $throttleKey, 'code');

        $record = $this->latestUnusedCode($column, $destination, $purpose, $user);

        if (! $record instanceof OneTimeCode || ! $this->claimAttempt($record)) {
            return null;
        }

        if (! hash_equals($record->code_hash, $this->hash($code)) || ! $this->consume($record)) {
            return null;
        }

        $this->throttleService->clear('one_time_code_checks', $throttleKey);

        return $record;
    }

    protected function hash(string $code): string
    {
        return hash_hmac('sha256', $code, Config::string('app.key'));
    }

    protected function latestUnusedCode(string $column, string $destination, OneTimeCodePurpose $purpose, ?User $user): ?OneTimeCode
    {
        return $this->query()
            ->where($column, $destination)
            ->where('purpose', $purpose)
            ->when($user instanceof User, fn (Builder $query): Builder => $query->where('user_id', $user?->getKey()))
            ->whereNull('consumed_at')
            ->latest('id')
            ->first();
    }

    protected function claimAttempt(OneTimeCode $record): bool
    {
        return $this->unusedCode($record)
            ->where('attempts', '<', $this->maxAttempts())
            ->unexpired()
            ->increment('attempts') === 1;
    }

    protected function consume(OneTimeCode $record): bool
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
