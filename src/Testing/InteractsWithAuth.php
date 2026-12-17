<?php

declare(strict_types=1);

namespace Haztakki\Auth\Testing;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\DpopMode;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Events\SecurityActivity;
use Haztakki\Auth\Guards\TokenGuard;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\DeviceTokenService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\ClientSignIn;
use Haztakki\Auth\Support\NewDeviceToken;
use Haztakki\Auth\Support\Strings;
use Haztakki\Auth\Support\TokenGuards;
use Haztakki\Auth\Support\TokenKeys;
use Illuminate\Foundation\Testing\TestCase;
use Illuminate\Http\Request as HttpRequest;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Session;
use LogicException;
use PHPUnit\Framework\Assert;
use PragmaRX\Google2FA\Google2FA;
use ReflectionClass;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;

/**
 * @mixin TestCase
 */
trait InteractsWithAuth
{
    /**
     * The token and DPoP key of the application actingAsDevice() acts as.
     *
     * @var array{token: string, key: DpopKey|null}|null
     */
    protected ?array $actingAsDevice = null;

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

    /**
     * Acts as an application signed in with a token. Each request is
     * sent as the application sends it, with the token and a new
     * DPoP proof signed by $key, over HTTPS, until its token is
     * revoked. Calling it again acts as the newer device only.
     *
     * @param  list<string>  $abilities
     * @param  string  $guard  a token guard, which every token guard accepts the token on
     */
    public function actingAsDevice(User $user, array $abilities = ['*'], string $guard = 'token', ?Client $client = null, ?DpopKey $key = null): DeviceSession
    {
        Assert::assertContains($guard, TokenGuards::names(), "The [{$guard}] guard doesn't use the [".TokenGuard::DRIVER.'] driver.');

        $this->ensureTokenKey();

        // With DPoP off, the token is a bearer token, as an application's would be.
        $key = DpopMode::configured() === DpopMode::Off ? null : ($key ?? new DpopKey);

        $issued = App::make(DeviceTokenService::class)->issue(
            $user,
            HttpRequest::create('https://localhost/', 'POST'),
            ($client ?? $this->fakeClient())->withDpopKey($key?->thumbprint()),
            $abilities,
        );

        $this->actingAsDevice = ['token' => $issued->token, 'key' => $key];

        return $issued->device;
    }

    /**
     * Signs an application in as the user would, skipping the code checks, and returns what the application would be sent.
     */
    public function signInWithClient(User $user, ?Client $client = null, bool|string|null $remember = null): ClientSignIn
    {
        $this->ensureTokenKey();

        return App::make(SignInService::class)
            ->forClient($client ?? $this->fakeClient())
            ->signInWithoutChallenge($user, $remember, HttpRequest::create('https://localhost/', 'POST'), alert: false);
    }

    /**
     * An application with its own DPoP key, which signs requests with $key->proof().
     */
    public function fakeClient(string $name = 'Test App', ?DpopKey $key = null, ?string $deviceKey = null, ?string $trustKey = null): Client
    {
        return new Client($name, 'test', '1.0', 'Test device', $deviceKey, $trustKey, ($key ?? new DpopKey)->thumbprint());
    }

    public function assertTokenRevoked(NewDeviceToken|DeviceSession $token): void
    {
        $device = $this->tokenDevice($token);

        Assert::assertNull(AuthConfig::deviceSessionModel()::query()->find($device->getKey()), 'The token was not revoked.');
    }

    public function assertTokenActive(NewDeviceToken|DeviceSession $token): void
    {
        $device = $this->tokenDevice($token);
        $current = AuthConfig::deviceSessionModel()::query()->find($device->getKey());

        Assert::assertTrue($current instanceof DeviceSession && ! App::make(DeviceSessionService::class)->isExpired($current), 'The token is not active.');
    }

    public function recordedDevice(User $user): ?DeviceSession
    {
        return $user->deviceSessions()
            ->where('session_id', Session::getId())
            ->first();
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
            $user->securityEvents()
                ->where('type', $type)
                ->exists(),
            "The security log has no [{$type}] entry for the user.",
        );
    }

    public function assertSecurityNotLogged(User $user, string $type): void
    {
        $type = $this->securityLogType($type);

        Assert::assertFalse(
            $user->securityEvents()
                ->where('type', $type)
                ->exists(),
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
     * Sends the request as the application actingAsDevice() acts as, when there is
     * one: over HTTPS, with the token and a proof made for this one request.
     *
     * @param  SymfonyRequest  $symfonyRequest
     * @return HttpRequest
     */
    protected function createTestRequest($symfonyRequest)
    {
        $request = parent::createTestRequest($symfonyRequest);

        if ($this->actingAsDevice === null || $request->headers->has('Authorization')) {
            return $request;
        }

        // An application only sends its token over HTTPS.
        if (! $request->isSecure()) {
            $request->server->set('HTTPS', 'on');

            if ($request->server->get('SERVER_PORT') === 80) {
                $request->server->set('SERVER_PORT', 443);
            }
        }

        foreach ($this->actingDeviceHeaders($request->getMethod(), $request->getUri()) as $name => $value) {
            $request->headers->set($name, $value);
            $request->server->set('HTTP_'.strtoupper(str_replace('-', '_', $name)), $value);
        }

        return $request;
    }

    /**
     * The token, and a proof made for this one request with a current nonce.
     *
     * @return array<string, string>
     */
    protected function actingDeviceHeaders(string $method, string $url): array
    {
        ['token' => $token, 'key' => $key] = $this->actingAsDevice ?? throw new LogicException('Nothing is acting as a device.');

        if ($key === null) {
            return ['Authorization' => 'Bearer '.$token];
        }

        return [
            'Authorization' => 'DPoP '.$token,
            'DPoP' => $key->proof($method, $url, accessToken: $token),
        ];
    }

    protected function tokenDevice(NewDeviceToken|DeviceSession $token): DeviceSession
    {
        if ($token instanceof DeviceSession) {
            return $token;
        }

        return $token->device;
    }

    protected function ensureTokenKey(): void
    {
        if (! TokenKeys::isConfigured()) {
            Config::set('haztakki-auth.tokens.key', TokenKeys::generate());
        }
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
