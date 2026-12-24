<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\InvitationMethod;
use Haztakki\Auth\Events\InvitationAccepted;
use Haztakki\Auth\Events\UserInvited;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Sms\SendSms;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\ClientSignIn;
use Haztakki\Auth\Support\EmailUrl;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PhoneNumber;
use Haztakki\Auth\Support\RecipientLocale;
use Haztakki\Auth\Support\Strings;
use Illuminate\Auth\Events\Verified;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Str;
use SensitiveParameter;

class InvitationService
{
    public function __construct(
        protected SignInService $signInService,
        protected ThrottleService $throttleService,
        protected RememberService $rememberService,
    ) {}

    /**
     * @param  array{name: string, email: string, phone?: string|null}  $attributes
     */
    public function invite(array $attributes, ?User $invitedBy = null, InvitationMethod $via = InvitationMethod::Email): User
    {
        Feature::Invitations->ensureEnabled();

        $phone = Strings::filled($attributes['phone'] ?? null);

        if ($phone !== null || $via === InvitationMethod::Sms) {
            Feature::Phone->ensureEnabled();
        }

        AuthConfiguration::userModel()::ensureEmailAvailable($attributes['email']);

        $this->ensurePhoneUsable($phone, $via);

        $this->throttle($attributes['email'], $phone, $via);

        return AuthConfiguration::userModel()::query()
            ->getConnection()
            ->transaction(function () use ($attributes, $phone, $invitedBy, $via): User {
                $user = AuthConfiguration::userModel()::query()->make([
                    'name' => $attributes['name'],
                    'email' => $attributes['email'],
                ]);

                $user->forceFill([
                    'password' => $this->unusablePassword(),
                    'pending_phone' => $phone,
                    'invited_at' => Date::now(),
                    'invited_via' => $via,
                ])
                    ->save();

                UserInvited::dispatch($user, $invitedBy, $via);

                $this->send($user);

                return $user;
            });
    }

    public function resend(User $user, ?InvitationMethod $via = null): void
    {
        Feature::Invitations->ensureEnabled();

        if (! $user->hasUnacceptedInvitation()) {
            return;
        }

        $via ??= $user->invited_via ?? InvitationMethod::Email;

        $phone = Strings::filled($user->pending_phone);

        if ($via === InvitationMethod::Sms) {
            Feature::Phone->ensureEnabled();

            $this->ensurePhoneUsable($phone, $via, $user);
        }

        $this->throttle($user->email, $phone, $via);

        $user->getConnection()->transaction(function () use ($user, $via): void {
            $user->forceFill([
                'password' => $this->unusablePassword(),
                'invited_at' => Date::now(),
                'invited_via' => $via,
            ])
                ->save();

            $this->send($user);
        });
    }

    public function revoke(User $user): bool
    {
        if (! $user->hasUnacceptedInvitation()) {
            return false;
        }

        $user->forceFill([
            'invited_at' => null,
            'invited_via' => null,
        ])
            ->save();

        return true;
    }

    public function accept(User $user, #[SensitiveParameter] string $password, bool|string|null $remember, Request $request): void
    {
        Feature::Invitations->ensureEnabled();

        $this->rememberService->resolve($remember);

        $this->acceptInvitation($user, $password, $request);

        $this->signInService->signInNewAccount($user, $remember, $request);
    }

    /**
     * @param  list<string>|null  $abilities
     */
    public function acceptForClient(User $user, #[SensitiveParameter] string $password, Client $client, bool|string|null $remember, Request $request, ?array $abilities = null): ClientSignIn
    {
        Feature::Invitations->ensureEnabled();

        $clientSignIn = $this->signInService->forClient($client, $abilities);

        $clientSignIn->ensureCanSignIn($request);

        $this->rememberService->resolve($remember);

        $this->acceptInvitation($user, $password, $request);

        return $clientSignIn->signInWithoutChallenge($user, $remember, $request, alert: false);
    }

    public function isExpired(User $user): bool
    {
        return $user->hasUnacceptedInvitation() && $this->linkExpiresAt($user)->isPast();
    }

    public function expiresAt(User $user): ?CarbonInterface
    {
        return $user->hasUnacceptedInvitation() ? $this->linkExpiresAt($user) : null;
    }

    protected function acceptInvitation(User $user, #[SensitiveParameter] string $password, Request $request): void
    {
        $this->ensureInvitationUsable($user, $request);

        $byEmail = $user->invited_via !== InvitationMethod::Sms;

        $phone = Strings::filled($user->pending_phone);

        $user->forceFill([
            'password' => $password,
            'invited_at' => null,
            'invited_via' => null,
        ]);

        if ($byEmail) {
            $user->email_verified_at ??= Date::now();
        } elseif ($phone !== null && ! PhoneNumber::belongsToAnotherUser($phone, $user)) {
            $user->fillVerifiedPhone($phone);
        }

        $user->save();

        if ($byEmail) {
            Event::dispatch(new Verified($user));
        }

        InvitationAccepted::dispatch($user);
    }

    protected function ensureInvitationUsable(User $user, Request $request): void
    {
        if (! $user->hasUnacceptedInvitation() || $this->isExpired($user) || ! $this->linkMatches($user, $request) || $user->hasTwoFactorEnabled()) {
            throw Errors::on('password', 'haztakki-auth::invitations.expired');
        }
    }

    // A random password that nobody knows keeps the account closed until its invitation is accepted.
    protected function unusablePassword(): string
    {
        return Str::random(64);
    }

    protected function url(User $user): string
    {
        return EmailUrl::signed('invitation_accept', $user, $this->linkExpiresAt($user), [
            'invitation' => $this->invitationKey($user),
        ]);
    }

    protected function invitationKey(User $user): string
    {
        return hash_hmac('sha256', implode('|', [
            $user->email,
            $user->pending_phone,
            $user->invited_via?->value,
            $user->invited_at?->getTimestamp(),
            $user->getAuthPassword(),
        ]), Config::string('app.key'));
    }

    protected function linkMatches(User $user, Request $request): bool
    {
        $key = $request->query('invitation');

        return is_string($key) && hash_equals($this->invitationKey($user), $key);
    }

    protected function throttle(string $email, ?string $phone, InvitationMethod $via): void
    {
        $bySms = $via === InvitationMethod::Sms;

        $this->throttleService->hit('invitations', AuthConfiguration::userModel()::normaliseEmail($email), $bySms ? 'phone' : 'email');

        if ($bySms && $phone !== null) {
            $this->throttleService->hitSmsFromThisAddress();

            $this->throttleService->hit('sms_per_number', 'invitation|'.$phone, 'phone');
        }
    }

    protected function send(User $user): void
    {
        $phone = Strings::filled($user->pending_phone);

        if ($user->invited_via === InvitationMethod::Sms && $phone !== null) {
            SendSms::dispatch($phone, Lang::get('haztakki-auth::sms.invitation', [
                'app' => Config::string('app.name'),
                'url' => $this->url($user),
            ], RecipientLocale::forSomeoneElse($user)));

            return;
        }

        $user->notify(AuthConfiguration::notification('invitation', $this->url($user))->locale(RecipientLocale::forSomeoneElse($user)));
    }

    protected function ensurePhoneUsable(?string $phone, InvitationMethod $via, ?User $user = null): void
    {
        if ($phone === null) {
            if ($via === InvitationMethod::Sms) {
                throw Errors::on('phone', 'haztakki-auth::invitations.phone_required');
            }

            return;
        }

        PhoneNumber::ensureValid($phone);

        if (PhoneNumber::belongsToAnotherUser($phone, $user)) {
            throw Errors::phoneInUse('phone');
        }
    }

    protected function linkExpiresAt(User $user): CarbonInterface
    {
        return ($user->invited_at ?? Date::now())->copy()->addDays(AuthConfiguration::integer('invitations.expiry_in_days'));
    }
}
