<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Contracts\ChallengeStore;
use Haztakki\Auth\Enums\ChallengeType;
use Haztakki\Auth\Enums\DpopMode;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Events\TwoFactorChallengeFailed;
use Haztakki\Auth\Exceptions\CodeRecentlySentException;
use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Exceptions\InsecureRequestException;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\ClientSignIn;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PasskeyOptions;
use Haztakki\Auth\Support\PasswordFingerprint;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\TokenKeys;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Date;
use Illuminate\Validation\ValidationException;
use Laravel\Passkeys\Actions\GenerateVerificationOptions;
use Laravel\Passkeys\Exceptions\InvalidPasskeyException;
use Laravel\Passkeys\Passkeys;
use SensitiveParameter;

/**
 * Signs an application in for a token. It follows the browser's sign-in step for step, with two-factor and
 * new device checks, but keeps the part-way sign-in in a challenge store and finishes by issuing a token.
 *
 * Get one from SignInService::forClient().
 */
class ClientSignInService
{
    /**
     * @param  list<string>|null  $abilities
     */
    public function __construct(
        protected Client $client,
        protected SignInService $signInService,
        protected TwoFactorService $twoFactorService,
        protected OneTimeCodeService $oneTimeCodeService,
        protected SignInHistoryService $signInHistoryService,
        protected TrustedDeviceService $trustedDeviceService,
        protected DeviceTokenService $deviceTokenService,
        protected RememberService $rememberService,
        protected ImpersonationService $impersonationService,
        protected ChallengeStore $challengeStore,
        protected InvitationService $invitationService,
        protected SecurityLogService $securityLogService,
        protected PasskeyService $passkeyService,
        protected ?array $abilities = null,
    ) {}

    public function client(): Client
    {
        return $this->client;
    }

    public function attemptPassword(string $email, #[SensitiveParameter] string $password, bool|string|null $remember, Request $request): ClientSignIn
    {
        $this->ensureCanSignIn($request);

        $remember = $this->rememberService->resolve($remember);
        $user = $this->signInService->passwordOwner($email, $password, $request);

        return $this->beginSignIn($user, $remember, $request, FirstFactor::Password);
    }

    public function sendPhoneCode(string $phone): void
    {
        $this->ensureCanSignIn();

        $this->signInService->sendPhoneCode($phone);
    }

    public function attemptPhoneCode(string $phone, #[SensitiveParameter] string $code, bool|string|null $remember, Request $request): ClientSignIn
    {
        $this->ensureCanSignIn($request);

        $remember = $this->rememberService->resolve($remember);
        $user = $this->signInService->phoneCodeOwnerOrFail($phone, $code);

        return $this->beginSignIn($user, $remember, $request, FirstFactor::SmsCode);
    }

    public function sendEmailCode(string $email): void
    {
        $this->ensureCanSignIn();

        $this->signInService->sendEmailCode($email);
    }

    public function attemptEmailCode(string $email, #[SensitiveParameter] string $code, bool|string|null $remember, Request $request): ClientSignIn
    {
        $this->ensureCanSignIn($request);

        $remember = $this->rememberService->resolve($remember);
        $user = $this->signInService->emailCodeOwnerOrFail($email, $code);

        return $this->beginSignIn($user, $remember, $request, FirstFactor::EmailCode);
    }

    /**
     * The first step of a passkey sign-in: options for Credential Manager, and a challenge to send back with its response.
     */
    public function passkeyOptions(): PasskeyOptions
    {
        $this->ensureCanSignIn();
        Feature::Passkeys->ensureEnabled();

        return $this->passkeyService->startCeremony(ChallengeType::Passkey, App::make(GenerateVerificationOptions::class)(), [
            'dpop_jkt' => $this->client->dpopJkt,
            'abilities' => $this->abilities === null ? null : json_encode($this->abilities),
        ]);
    }

    /**
     * The second step. A passkey is a second factor in itself, so this signs the application in, as a browser's passkey sign-in does.
     *
     * @param  array<array-key, mixed>  $credential
     */
    public function attemptPasskey(#[SensitiveParameter] string $challenge, array $credential, bool|string|null $remember, Request $request): ClientSignIn
    {
        $this->ensureCanSignIn($request);
        Feature::Passkeys->ensureEnabled();

        $remember = $this->rememberService->resolve($remember);
        [$options, $data] = $this->passkeyService->takeCeremony($challenge, ChallengeType::Passkey, fn (array $data) => $this->ensureSameKey($data['dpop_jkt'] ?? null));

        $passkey = $this->passkeyService->verify($options, $credential);
        $user = $passkey->user;

        if (! $user instanceof User || ! Passkeys::allowsLogin($request, $passkey)) {
            throw InvalidPasskeyException::make('Unable to sign in with this account.');
        }

        $this->abilities = $this->storedAbilities($data);

        $signIn = $this->finish($user, $remember, $request);

        $this->twoFactorService->secondFactorProven($user);

        return $signIn;
    }

    /**
     * Use after checking the first factor yourself, as SignInService::beginSignIn() is for browsers.
     */
    public function beginSignIn(User $user, bool|string|null $remember, Request $request, FirstFactor $firstFactor = FirstFactor::Custom): ClientSignIn
    {
        $this->ensureCanSignIn($request);

        $remember = $this->rememberService->resolve($remember);

        if ($this->twoFactorService->isEnabledFor($user) && ! $this->trustedDeviceService->isTrustedClient($user, $this->client->trustKey, $this->client->dpopJkt)) {
            return $this->challenge($user, $remember, ChallengeType::TwoFactor, $firstFactor);
        }

        if (! $firstFactor->provesMailbox() && Feature::NewDeviceVerification->isEnabled() && ! $this->signInHistoryService->isRecognisedClient($user, $this->client->deviceKey)) {
            $challenge = $this->challenge($user, $remember, ChallengeType::Device, $firstFactor);

            $this->sendDeviceCode($user);

            return $challenge;
        }

        return $this->finish($user, $remember, $request);
    }

    public function completeTwoFactorChallenge(#[SensitiveParameter] string $challenge, #[SensitiveParameter] string $code, Request $request, bool $trustDevice = false): ClientSignIn
    {
        $this->ensureCanSignIn($request);

        [$user, $data] = $this->pendingOrFail($challenge, ChallengeType::TwoFactor);

        if (! $this->twoFactorService->verifyCodeOrRecoveryCode($user, $code)) {
            TwoFactorChallengeFailed::dispatch($user);

            $this->countFailure($challenge);

            throw Errors::codeIncorrect();
        }

        $signIn = $this->finishChallenge($challenge, $user, $data, $request);

        if (! $trustDevice || ! Feature::TrustedDevices->isEnabled()) {
            return $signIn;
        }

        return new ClientSignIn($signIn->result, token: $signIn->token, deviceKey: $signIn->deviceKey, trustKey: $this->trustedDeviceService->trustClient($user, $this->client->dpopJkt));
    }

    public function completeDeviceVerification(#[SensitiveParameter] string $challenge, #[SensitiveParameter] string $code, Request $request): ClientSignIn
    {
        $this->ensureCanSignIn($request);

        [$user, $data] = $this->pendingOrFail($challenge, ChallengeType::Device);

        if ($this->oneTimeCodeService->verifyEmail($user->email, OneTimeCodePurpose::NewDevice, $code, $user) === null) {
            $this->countFailure($challenge);

            throw Errors::codeIncorrectOrExpired();
        }

        return $this->finishChallenge($challenge, $user, $data, $request);
    }

    public function resendDeviceVerification(#[SensitiveParameter] string $challenge): void
    {
        $this->ensureCanSignIn();

        [$user] = $this->pendingOrFail($challenge, ChallengeType::Device);

        $this->oneTimeCodeService->sendNewDeviceCode($user);
    }

    /**
     * @internal
     *
     * The person a two-factor challenge is for, and how they began, without using it up.
     *
     * @return array{0: User, 1: FirstFactor|null}
     */
    public function twoFactorChallengeOrFail(#[SensitiveParameter] string $challenge): array
    {
        $this->ensureCanSignIn();

        [$user, $data] = $this->pendingOrFail($challenge, ChallengeType::TwoFactor);
        $firstFactor = $data['first_factor'] ?? null;

        return [$user, is_string($firstFactor) ? FirstFactor::tryFrom($firstFactor) : null];
    }

    /**
     * Who a challenge is for, if it's still current, without using it up.
     */
    public function challengedUser(#[SensitiveParameter] string $challenge): ?User
    {
        $pending = $this->pending($challenge);

        // Only the application holding the key the sign-in started with may learn whose it is.
        if ($pending === null || ($pending[1]['dpop_jkt'] ?? null) !== $this->client->dpopJkt) {
            return null;
        }

        return $pending[0];
    }

    /**
     * @internal
     *
     * Signs in a person who has just proved who they are another way, as registering, accepting an invitation, or resetting a password does.
     */
    public function signInWithoutChallenge(User $user, bool|string|null $remember, Request $request, bool $alert = true): ClientSignIn
    {
        $this->ensureCanSignIn($request);

        return $this->finish($user, $this->rememberService->resolve($remember), $request, $alert);
    }

    /**
     * @internal
     */
    public function ensureCanSignIn(?Request $request = null): void
    {
        Feature::ApiTokens->ensureEnabled();
        Feature::DeviceSessions->ensureEnabled();

        if ($this->impersonationService->isImpersonating()) {
            throw ImpersonationException::notWithTokens();
        }

        if ($this->client->dpopJkt === null && DpopMode::configured() === DpopMode::Required) {
            throw DpopException::required();
        }

        // A token sent over plain HTTP could be read on the way, so the sign-in stops before a code is used up or a password is changed.
        if ($request instanceof Request && AuthConfig::boolean('tokens.require_https') && ! $request->isSecure() && ! App::environment('local')) {
            throw new InsecureRequestException;
        }

        // Checked before anything is written, so registering or resetting can't half-finish without a key.
        TokenKeys::current();
    }

    protected function challenge(User $user, ?string $remember, ChallengeType $type, FirstFactor $firstFactor): ClientSignIn
    {
        $expiresAt = Date::now()->addMinutes(AuthConfig::integer('sign_in.challenge_expiry_in_minutes'));

        $challenge = $this->challengeStore->start([
            'challenge' => $type->value,
            'first_factor' => $firstFactor->value,
            'id' => is_int($user->getKey()) || is_string($user->getKey()) ? $user->getKey() : null,
            'password' => PasswordFingerprint::of($user),
            'remember' => $remember,
            'expires_at' => $expiresAt->getTimestamp(),
            'dpop_jkt' => $this->client->dpopJkt,
            'abilities' => $this->abilities === null ? null : json_encode($this->abilities),
        ], AuthConfig::integer('sign_in.challenge_expiry_in_minutes') * 60);

        return new ClientSignIn(
            $type === ChallengeType::TwoFactor ? SignInResult::TwoFactorRequired : SignInResult::DeviceVerificationRequired,
            challenge: $challenge,
        );
    }

    /**
     * @return array{0: User, 1: array<string, scalar|null>}|null
     */
    protected function pending(#[SensitiveParameter] string $challenge, ?ChallengeType $type = null): ?array
    {
        $data = $this->challengeStore->find($challenge);

        $found = is_string($data['challenge'] ?? null) ? ChallengeType::tryFrom($data['challenge']) : null;

        // Passkey ceremonies share the store but name no one, so they are never a pending sign-in.
        if ($found === null || ($type !== null ? $found !== $type : ! $found->awaitsCode())) {
            return null;
        }

        $expiresAt = $data['expires_at'] ?? null;
        $id = $data['id'] ?? null;

        if (! is_int($expiresAt) || $expiresAt <= Date::now()->getTimestamp() || (! is_int($id) && ! is_string($id))) {
            $this->challengeStore->forget($challenge);

            return null;
        }

        $user = AuthConfig::userModel()::query()
            ->whereKey($id)
            ->first();

        // A password changed since the first step cancels the sign-in.
        if (! $user instanceof User || ! PasswordFingerprint::matches($user, $data['password'] ?? null)) {
            $this->challengeStore->forget($challenge);

            return null;
        }

        return [$user, $data];
    }

    /**
     * @return array{0: User, 1: array<string, scalar|null>}
     */
    protected function pendingOrFail(#[SensitiveParameter] string $challenge, ChallengeType $type): array
    {
        $pending = $this->pending($challenge, $type) ?? throw $this->challengeExpired();

        $this->ensureSameKey($pending[1]['dpop_jkt'] ?? null);

        return $pending;
    }

    /**
     * Every step of one sign-in is signed by the same key, so a stolen challenge is no use elsewhere.
     */
    protected function ensureSameKey(mixed $startedWith): void
    {
        if (! is_string($startedWith) ? $this->client->dpopJkt !== null : ($this->client->dpopJkt === null || ! hash_equals($startedWith, $this->client->dpopJkt))) {
            throw DpopException::keyChanged();
        }
    }

    /**
     * @param  array<string, scalar|null>  $data
     * @return list<string>|null
     */
    protected function storedAbilities(array $data): ?array
    {
        $abilities = is_string($data['abilities'] ?? null) ? json_decode($data['abilities'], true) : null;

        return is_array($abilities) ? array_values(array_filter($abilities, is_string(...))) : null;
    }

    protected function countFailure(#[SensitiveParameter] string $challenge): void
    {
        if ($this->challengeStore->failed($challenge) >= AuthConfig::integer('sign_in.challenge_max_attempts')) {
            $this->challengeStore->forget($challenge);
        }
    }

    /**
     * @param  array<string, scalar|null>  $data
     */
    protected function finishChallenge(#[SensitiveParameter] string $challenge, User $user, array $data, Request $request): ClientSignIn
    {
        if (! $this->challengeStore->claim($challenge)) {
            throw $this->challengeExpired();
        }

        $this->challengeStore->forget($challenge);

        $remember = $data['remember'] ?? null;

        // The token gets the abilities chosen when the sign-in started, whichever endpoint finishes it.
        $this->abilities = $this->storedAbilities($data);

        return $this->finish($user, is_string($remember) && RememberService::isChoice($remember) ? $remember : null, $request);
    }

    /**
     * A password changed since it was checked, such as by a reset in another request, ends this sign-in. The row
     * stays locked until the token is saved, so a reset that comes after waits for it, and then signs it out.
     */
    protected function ensurePasswordUnchanged(User $user, string $fingerprint): void
    {
        $current = $user->newQuery()
            ->whereKey($user->getKey())
            ->lockForUpdate()
            ->first();

        if (! $current instanceof User || ! PasswordFingerprint::matches($current, $fingerprint)) {
            throw $this->challengeExpired();
        }
    }

    protected function finish(User $user, ?string $remember, Request $request, bool $alert = true): ClientSignIn
    {
        $fingerprint = PasswordFingerprint::of($user);

        // Looked up now, as the lookup may call another server, and the account stays locked until the token is saved.
        App::make(CountryService::class)->countryCode(RequestDetails::ip($request->ip()));

        // All or nothing, so a failure part-way leaves no token that no
        // application received. Its events and alert email wait until
        // it's saved, so a sign-in that fails part-way tells no one.
        return $user->getConnection()->transaction(function () use ($user, $remember, $request, $alert, $fingerprint): ClientSignIn {
            $this->ensurePasswordUnchanged($user, $fingerprint);

            $token = $this->deviceTokenService->issue($user, $request, $this->client, $this->abilities, expiresAt: $this->expiresAt($remember), rememberChoice: $remember);

            $deviceKey = $this->signInHistoryService->recordClient($user, $request, $this->client->deviceKey, $alert);

            // As a browser's Login event does, a sign-in ends any invitation still waiting, and is logged.
            $this->invitationService->revoke($user);

            $this->securityLogService->record($user, 'signed_in', array_filter([
                'remembered' => $remember !== null,
                'app' => $this->client->name,
            ]));

            return new ClientSignIn(SignInResult::SignedIn, token: $token, deviceKey: $deviceKey);
        });
    }

    /**
     * The remember choice is how long the token lasts. With none, or forever, it lasts until it's idle too long.
     */
    protected function expiresAt(?string $remember): ?CarbonInterface
    {
        $minutes = $remember === null ? null : (AuthConfig::rememberChoices()[$remember] ?? null);

        return $minutes === null ? null : Date::now()->addMinutes($minutes);
    }

    protected function sendDeviceCode(User $user): void
    {
        try {
            $this->oneTimeCodeService->sendNewDeviceCode($user);
        } catch (CodeRecentlySentException) {
        }
    }

    protected function challengeExpired(): ValidationException
    {
        return Errors::on('code', 'This sign-in has expired. Please sign in again.');
    }
}
