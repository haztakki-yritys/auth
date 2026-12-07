<?php

declare(strict_types=1);

namespace Haztakki\Auth\Testing;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Events\SecurityActivity;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Support\Strings;
use Illuminate\Foundation\Testing\TestCase;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Session;
use PHPUnit\Framework\Assert;
use PragmaRX\Google2FA\Google2FA;
use ReflectionClass;

/**
 * @mixin TestCase
 */
trait InteractsWithAuth
{
    public function fakeSms(): FakeSmsTransport
    {
        $fake = new FakeSmsTransport;

        App::instance(SmsTransport::class, $fake);

        return $fake;
    }

    public function actingAsWithDevice(User $user, ?string $userAgent = null): static
    {
        $this->actingAs($user);

        Session::start();

        App::make(DeviceSessionService::class)->touch($user, Session::getId(), '127.0.0.1', $userAgent ?? 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15');

        Session::save();

        return $this->withCookie(Config::string('session.cookie'), Session::getId());
    }

    public function recordedDevice(User $user): ?DeviceSession
    {
        return $user->deviceSessions()->where('session_id', Session::getId())->first();
    }

    public function assertSecurityEmailSent(User $user, string $notification): void
    {
        Notification::assertSentTo($user, $this->securityEmailClass($notification));
    }

    public function assertSecurityEmailNotSent(User $user, string $notification): void
    {
        Notification::assertNotSentTo($user, $this->securityEmailClass($notification));
    }

    public function emailedCode(User $user, OneTimeCodePurpose $purpose = OneTimeCodePurpose::EmailSignIn): string
    {
        $codes = Notification::sent($user, AuthConfig::notificationClass('sign_in_code'))
            ->filter(fn (object $notification): bool => ($notification->purpose ?? null) === $purpose);

        Assert::assertNotEmpty($codes, "No [{$purpose->value}] code was emailed to the user.");

        return (string) $codes->last()->code;
    }

    public function assertSecurityLogged(User $user, string $type): void
    {
        $type = $this->securityLogType($type);

        Assert::assertTrue(
            $user->securityEvents()->where('type', $type)->exists(),
            "The security log has no [{$type}] entry for the user.",
        );
    }

    public function assertSecurityNotLogged(User $user, string $type): void
    {
        $type = $this->securityLogType($type);

        Assert::assertFalse(
            $user->securityEvents()->where('type', $type)->exists(),
            "The security log has a [{$type}] entry for the user.",
        );
    }

    public function confirmIdentity(User $user, ConfirmationMethod $method = ConfirmationMethod::TwoFactor): void
    {
        App::make(IdentityConfirmationService::class)->markConfirmed($user, $method);
    }

    public function twoFactorCode(User $user): string
    {
        $secret = Strings::filled($user->fresh()?->two_factor_secret);

        Assert::assertNotNull($secret, 'The user has no two-factor secret.');

        return App::make(Google2FA::class)->getCurrentOtp(Crypt::decryptString($secret));
    }

    /**
     * @return class-string
     */
    protected function securityEmailClass(string $notification): string
    {
        return class_exists($notification) ? $notification : AuthConfig::notificationClass($notification);
    }

    protected function securityLogType(string $type): string
    {
        if (is_a($type, SecurityActivity::class, true)) {
            return (new ReflectionClass($type))->newInstanceWithoutConstructor()->type();
        }

        Assert::assertFalse(class_exists($type), "[{$type}] isn't a security event. Pass a class from Haztakki\\Auth\\Events, or a type.");

        return $type;
    }
}
