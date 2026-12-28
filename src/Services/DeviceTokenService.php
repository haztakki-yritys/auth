<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\DpopMode;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Enums\TokenKeyUse;
use Haztakki\Auth\Events\DeviceTokenIssued;
use Haztakki\Auth\Events\DeviceTokenRevoked;
use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Exceptions\ImpersonationException;
use Haztakki\Auth\Exceptions\InsecureRequestException;
use Haztakki\Auth\Guards\TokenGuard;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\NewDeviceToken;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\TokenGuards;
use Haztakki\Auth\Support\TokenKeys;
use Haztakki\Auth\Support\TokenString;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection as EloquentCollection;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Date;
use InvalidArgumentException;
use SensitiveParameter;

class DeviceTokenService
{
    public function __construct(
        protected DeviceSessionService $deviceSessionService,
        protected ImpersonationService $impersonationService,
        protected SignOutNoticeService $signOutNoticeService,
    ) {}

    /**
     * @param  list<string>|null  $abilities
     */
    public function issue(User $user, Request $request, Client $client, ?array $abilities = null, ?CarbonInterface $expiresAt = null, ?string $rememberChoice = null, ?ConfirmationMethod $confirmedWith = null): NewDeviceToken
    {
        $newToken = $this->create($user, $request, $client, $abilities, $expiresAt, [
            'remember_choice' => $rememberChoice,
            'remembered_until' => $expiresAt === null ? null : $this->expiresAt($expiresAt),
            'confirmed_at' => $confirmedWith === null ? null : Date::now(),
            'confirmed_method' => $confirmedWith,
        ]);

        DeviceTokenIssued::dispatch($user, $newToken->device);

        return $newToken;
    }

    // It's no sign-in of the user's, so it isn't announced as one.
    /**
     * @internal
     *
     * @param  list<string>|null  $abilities
     */
    public function issueForImpersonation(User $user, DeviceSession $impersonatorDevice, Request $request, Client $client, ?array $abilities, CarbonInterface $expiresAt): NewDeviceToken
    {
        return $this->create($user, $request, $client, $abilities, $expiresAt, [
            'impersonator_id' => $impersonatorDevice->user_id,
            'impersonator_device_id' => $impersonatorDevice->getKey(),
        ]);
    }

    /**
     * @internal
     */
    public function find(#[SensitiveParameter] string $token): ?DeviceSession
    {
        if (! TokenString::isWellFormed($token)) {
            return null;
        }

        foreach (TokenKeys::all() as $index => $key) {
            $hash = TokenKeys::hash($token, TokenKeyUse::Tokens, $key);

            $device = $this->query()
                ->where('token_hash', $hash)
                ->first();

            if (! $device instanceof DeviceSession || ! hash_equals((string) $device->token_hash, $hash)) {
                continue;
            }

            if ($index > 0) {
                $this->restore($device, $token);
            }

            return $device;
        }

        return null;
    }

    // For finding what happened to a token that no longer works.
    /**
     * @internal
     *
     * @return list<string>
     */
    public function hashes(#[SensitiveParameter] string $token): array
    {
        if (! TokenString::isWellFormed($token)) {
            return [];
        }

        return array_map(fn (string $key): string => TokenKeys::hash($token, TokenKeyUse::Tokens, $key), TokenKeys::all());
    }

    /**
     * @internal
     */
    public function touch(DeviceSession $device, Request $request): void
    {
        if (Date::now()->getTimestamp() - $device->last_activity < $this->deviceSessionService->refreshIntervalInSeconds()) {
            return;
        }

        $device->forceFill([
            'last_activity' => Date::now()->getTimestamp(),
            'ip_address' => RequestDetails::ip($request->ip()),
            'user_agent' => RequestDetails::userAgent($request->userAgent()),
        ])->save();
    }

    public function signOutCurrent(): bool
    {
        $device = CurrentDevice::token();

        if (! $device instanceof DeviceSession) {
            return false;
        }

        $this->revoke($device, DeviceSessionEndReason::SignedOut);

        CurrentDevice::forgetToken();

        foreach (TokenGuards::names() as $guard) {
            $tokenGuard = Auth::guard($guard);

            if ($tokenGuard instanceof TokenGuard) {
                $tokenGuard->signedOut();
            }
        }

        return true;
    }

    public function revokeAll(?User $user = null): int
    {
        $revoked = 0;

        $this->query()
            ->whereNotNull('token_hash')
            ->when($user, fn (Builder $query, User $owner): Builder => $query->belongingTo($owner))
            ->with('user')
            ->chunkById($this->revokeBatchSize(), function (EloquentCollection $devices) use (&$revoked): void {
                foreach ($devices as $device) {
                    // So the application is told it was signed out, rather than that its token is unknown.
                    $this->signOutNoticeService->recordForToken((string) $device->token_hash, SignOutReason::SignedOut, dpopJkt: $device->dpop_jkt);

                    $this->revoke($device, DeviceSessionEndReason::SignedOutRemotely);

                    $revoked++;
                }
            });

        return $revoked;
    }

    /**
     * @internal
     *
     * @return array{current: string, current_count: int, other_count: int}
     */
    public function keyStatus(): array
    {
        $current = TokenKeys::id();

        $tokens = $this->query()->whereNotNull('token_hash');

        return [
            'current' => $current,
            'current_count' => (clone $tokens)->where('token_key_id', $current)->count(),
            'other_count' => (clone $tokens)
                ->where(fn (Builder $query): Builder => $query
                    ->where('token_key_id', '!=', $current)
                    ->orWhereNull('token_key_id'))
                ->count(),
        ];
    }

    /**
     * @internal
     */
    public function revoke(DeviceSession $device, DeviceSessionEndReason $reason): void
    {
        $user = $device->user;

        // Two requests can revoke the same token. Only the one that removed it says so.
        if (! $this->deviceSessionService->revoke($device, $reason)) {
            return;
        }

        if ($user instanceof User && $reason !== DeviceSessionEndReason::Expired && ! $device->isImpersonation()) {
            DeviceTokenRevoked::dispatch($user, $device, $reason);
        }
    }

    /**
     * @internal
     *
     * @param  list<string>|null  $abilities
     */
    public function ensureCanIssue(Request $request, Client $client, ?array $abilities = null): void
    {
        $this->ensureEnabled();

        $this->ensureNotImpersonating();

        $this->ensureBoundWhenRequired($client);

        $this->ensureSecure($request);

        $this->ensureAbilitiesAreValid($abilities);
    }

    /**
     * @internal
     *
     * @param  list<string>|null  $abilities
     */
    public function ensureAbilitiesAreValid(?array $abilities): void
    {
        $this->abilities($abilities);
    }

    /**
     * @param  list<string>|null  $abilities
     * @param  array<string, mixed>  $columns
     */
    protected function create(User $user, Request $request, Client $client, ?array $abilities, ?CarbonInterface $expiresAt, array $columns): NewDeviceToken
    {
        $this->ensureCanIssue($request, $client, $abilities);

        $token = TokenString::generate();

        $key = TokenKeys::current();

        $now = Date::now();

        // Forced, as the token's columns are never mass assignable.
        $device = AuthConfig::deviceSessionModel()::query()->forceCreate([
            'user_id' => $user->getKey(),
            'token_hash' => TokenKeys::hash($token, TokenKeyUse::Tokens, $key),
            'token_key_id' => TokenKeys::id($key),
            'dpop_jkt' => $client->dpopJkt,
            'abilities' => $this->abilities($abilities),
            'client_name' => $client->name,
            'client_platform' => $client->platform,
            'client_version' => $client->version,
            'device_name' => $client->deviceName,
            'ip_address' => RequestDetails::ip($request->ip()),
            'user_agent' => RequestDetails::userAgent($request->userAgent()),
            'last_activity' => $now->getTimestamp(),
            'expires_at' => $this->expiresAt($expiresAt),
            'created_at' => $now,
            ...$columns,
        ]);

        return new NewDeviceToken($token, $device);
    }

    protected function ensureEnabled(): void
    {
        Feature::ApiTokens->ensureEnabled();

        Feature::DeviceSessions->ensureEnabled();

        TokenKeys::current();
    }

    protected function ensureNotImpersonating(): void
    {
        if ($this->impersonationService->isImpersonating()) {
            throw ImpersonationException::stopFirst();
        }
    }

    protected function ensureBoundWhenRequired(Client $client): void
    {
        if ($client->dpopJkt === null && DpopMode::configured() === DpopMode::Required) {
            throw DpopException::required();
        }
    }

    // A token sent over plain HTTP could be read on the way, even though it's refused there later.
    protected function ensureSecure(Request $request): void
    {
        if (AuthConfig::boolean('tokens.require_https') && ! $request->isSecure() && ! App::environment('local')) {
            throw new InsecureRequestException;
        }
    }

    protected function restore(DeviceSession $device, #[SensitiveParameter] string $token): void
    {
        $key = TokenKeys::current();

        $device->forceFill([
            'token_hash' => TokenKeys::hash($token, TokenKeyUse::Tokens, $key),
            'token_key_id' => TokenKeys::id($key),
        ])->save();
    }

    /**
     * @param  list<string>|null  $abilities
     * @return list<string>
     */
    protected function abilities(?array $abilities): array
    {
        $abilities ??= AuthConfig::array('tokens.abilities');

        foreach ($abilities as $ability) {
            if (! is_string($ability) || preg_match('/^(\*|[a-z0-9][a-z0-9:._-]{0,99})$/', $ability) !== 1) {
                throw new InvalidArgumentException('A token ability is "*", or lowercase letters, digits, and ":._-".');
            }
        }

        return array_values(array_unique($abilities));
    }

    protected function expiresAt(?CarbonInterface $expiresAt): ?CarbonInterface
    {
        $maxLifetime = AuthConfig::nullableInteger('tokens.max_lifetime_in_days');

        if ($maxLifetime === null || $maxLifetime <= 0) {
            return $expiresAt;
        }

        $latest = Date::now()->addDays($maxLifetime);

        return $expiresAt === null || $expiresAt->greaterThan($latest) ? $latest : $expiresAt;
    }

    /**
     * @return Builder<DeviceSession>
     */
    protected function query(): Builder
    {
        return AuthConfig::deviceSessionModel()::query();
    }

    protected function revokeBatchSize(): int
    {
        return 500;
    }
}
