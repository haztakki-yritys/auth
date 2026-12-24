<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Contracts\ChallengeStore;
use Haztakki\Auth\Enums\ChallengeType;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PasskeyCredential;
use Haztakki\Auth\Support\PasskeyOptions;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Lang;
use Illuminate\Validation\ValidationException;
use Laravel\Passkeys\Actions\DeletePasskey;
use Laravel\Passkeys\Actions\GenerateRegistrationOptions;
use Laravel\Passkeys\Actions\GenerateVerificationOptions;
use Laravel\Passkeys\Actions\StorePasskey;
use Laravel\Passkeys\Actions\VerifyPasskey;
use Laravel\Passkeys\Exceptions\InvalidPasskeyException;
use Laravel\Passkeys\Passkey as BasePasskey;
use Laravel\Passkeys\Support\WebAuthn;
use LogicException;
use SensitiveParameter;
use Webauthn\Exception\WebauthnException;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialOptions;
use Webauthn\PublicKeyCredentialRequestOptions;

// An application has no session to keep a passkey ceremony in between its two steps,
// so it keeps them here. Browsers use the routes of laravel/passkeys for the same.
class PasskeyService
{
    public function __construct(
        protected ChallengeStore $challengeStore,
        protected GenerateRegistrationOptions $generateRegistrationOptions,
        protected StorePasskey $storePasskey,
        protected VerifyPasskey $verifyPasskey,
        protected DeletePasskey $deletePasskey,
    ) {}

    public function registrationOptions(User $user): PasskeyOptions
    {
        Feature::Passkeys->ensureEnabled();

        return $this->startCeremony(ChallengeType::PasskeyRegistration, ($this->generateRegistrationOptions)($user), $this->owner($user));
    }

    /**
     * @param  array<array-key, mixed>  $credential
     */
    public function register(User $user, #[SensitiveParameter] string $challenge, string $name, array $credential): Passkey
    {
        Feature::Passkeys->ensureEnabled();

        $options = $this->takeOwnCeremony($user, $challenge, ChallengeType::PasskeyRegistration);

        $publicKeyCredential = PasskeyCredential::parse($credential);

        try {
            $passkey = ($this->storePasskey)($user, $name, $publicKeyCredential, WebAuthn::fromJson($options, PublicKeyCredentialCreationOptions::class));
        } catch (WebauthnException) {
            throw InvalidPasskeyException::make(Lang::get('haztakki-auth::passkeys.registration_failed'));
        }

        return $this->ownModel($passkey);
    }

    public function delete(User $user, Passkey $passkey): void
    {
        Feature::Passkeys->ensureEnabled();

        if ((string) $passkey->user_id !== (string) $this->key($user)) {
            throw InvalidPasskeyException::make(Lang::get('haztakki-auth::passkeys.not_recognised'));
        }

        ($this->deletePasskey)($user, $passkey);
    }

    /**
     * @internal
     */
    public function confirmationOptions(User $user): PasskeyOptions
    {
        Feature::Passkeys->ensureEnabled();

        return $this->startCeremony(ChallengeType::PasskeyConfirmation, App::make(GenerateVerificationOptions::class)($user), $this->owner($user));
    }

    /**
     * @internal
     *
     * @param  array<array-key, mixed>  $credential
     */
    public function confirm(User $user, #[SensitiveParameter] string $challenge, array $credential): Passkey
    {
        Feature::Passkeys->ensureEnabled();

        return $this->verify($this->takeOwnCeremony($user, $challenge, ChallengeType::PasskeyConfirmation), $credential, $user);
    }

    /**
     * @internal
     *
     * @param  array<string, scalar|null>  $checks
     */
    public function startCeremony(ChallengeType $type, PublicKeyCredentialOptions $options, array $checks = []): PasskeyOptions
    {
        $lifetime = AuthConfiguration::integer('sign_in.challenge_expiry_in_minutes') * 60;

        $challenge = $this->challengeStore->start([
            ...$checks,
            'challenge' => $type->value,
            'options' => WebAuthn::toJson($options),
            'expires_at' => Date::now()
                ->addSeconds($lifetime)
                ->getTimestamp(),
        ], $lifetime);

        return new PasskeyOptions($challenge, WebAuthn::toBrowserArray($options));
    }

    // A ceremony is used up whether or not the passkey checks out, as a
    // WebAuthn challenge is good once. Who may finish it is checked
    // first, so a request from anyone else leaves it to its owner.
    /**
     * @internal
     *
     * @param  (callable(array<string, scalar|null>): void)|null  $ensureOwner
     * @return array{0: string, 1: array<string, scalar|null>}
     */
    public function takeCeremony(#[SensitiveParameter] string $challenge, ChallengeType $type, ?callable $ensureOwner = null): array
    {
        $ceremony = $this->challengeStore->find($challenge);

        $options = $ceremony['options'] ?? null;

        $expiresAt = $ceremony['expires_at'] ?? null;

        if ($ceremony === null || ($ceremony['challenge'] ?? null) !== $type->value || ! is_string($options) || ! is_int($expiresAt)) {
            throw $this->ceremonyExpired($type);
        }

        if ($ensureOwner !== null) {
            $ensureOwner($ceremony);
        }

        if ($expiresAt <= Date::now()->getTimestamp() || ! $this->challengeStore->claim($challenge)) {
            $this->challengeStore->forget($challenge);

            throw $this->ceremonyExpired($type);
        }

        $this->challengeStore->forget($challenge);

        return [$options, $ceremony];
    }

    /**
     * @internal
     *
     * @param  array<array-key, mixed>  $credential
     */
    public function verify(string $options, array $credential, ?User $user = null): Passkey
    {
        $publicKeyCredential = PasskeyCredential::parse($credential);

        try {
            $passkey = ($this->verifyPasskey)($publicKeyCredential, WebAuthn::fromJson($options, PublicKeyCredentialRequestOptions::class), $user);
        } catch (WebauthnException) {
            throw InvalidPasskeyException::make(Lang::get('haztakki-auth::passkeys.verification_failed'));
        }

        return $this->ownModel($passkey);
    }

    /**
     * @return array{id: int|string|null, device: int|string|null}
     */
    protected function owner(User $user): array
    {
        return [
            'id' => $this->key($user),
            'device' => $this->currentDevice($user),
        ];
    }

    protected function takeOwnCeremony(User $user, #[SensitiveParameter] string $challenge, ChallengeType $type): string
    {
        [$options] = $this->takeCeremony($challenge, $type, function (array $ceremony) use ($user, $type): void {
            if (($ceremony['id'] ?? null) !== $this->key($user) || ($ceremony['device'] ?? null) !== $this->currentDevice($user)) {
                throw $this->ceremonyExpired($type);
            }
        });

        return $options;
    }

    protected function ceremonyExpired(ChallengeType $type): ValidationException
    {
        return Errors::on('credential', $type === ChallengeType::PasskeyRegistration
            ? 'haztakki-auth::passkeys.registration_expired'
            : 'haztakki-auth::passkeys.verification_expired');
    }

    // The service provider points laravel/passkeys at the configured model, so this is always one.
    protected function ownModel(BasePasskey $passkey): Passkey
    {
        return $passkey instanceof Passkey ? $passkey : throw new LogicException('laravel/passkeys is not using '.AuthConfiguration::passkeyModel().'.');
    }

    protected function key(User $user): int|string|null
    {
        $key = $user->getKey();

        return is_int($key) || is_string($key) ? $key : null;
    }

    protected function currentDevice(User $user): int|string|null
    {
        $key = CurrentDevice::for($user)?->getKey();

        return is_int($key) || is_string($key) ? $key : null;
    }
}
