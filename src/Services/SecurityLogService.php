<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Closure;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\RequestDetails;
use Illuminate\Support\Facades\Context;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Request;

class SecurityLogService
{
    public function __construct(protected ImpersonationService $impersonationService) {}

    // Everything logged for another account while the callback runs names the actor, in jobs it queues too.
    /**
     * @template TResult
     *
     * @param  Closure(): TResult  $callback
     * @return TResult
     */
    public function actingAs(User $actor, Closure $callback): mixed
    {
        return Context::scope($callback, hidden: [
            $this->actorKey() => $actor->getKey(),
        ]);
    }

    /**
     * @param  array<string, mixed>  $details
     */
    public function record(User $user, string $type, array $details = [], ?User $impersonator = null): void
    {
        if (! Feature::SecurityLog->isEnabled() || ! $user->exists) {
            return;
        }

        AuthConfig::securityEventModel()::query()
            ->create([
                'user_id' => $user->getKey(),
                'impersonator_id' => ($impersonator ?? $this->impersonationService->impersonator())?->getKey(),
                'actor_id' => $this->actorOf($user),
                'type' => $type,
                'ip_address' => RequestDetails::ip(Request::ip()),
                'user_agent' => RequestDetails::userAgent(Request::userAgent()),
                'details' => $details === [] ? null : $details,
                'created_at' => Date::now(),
            ]);
    }

    /**
     * @internal
     */
    public function prune(): int
    {
        return AuthConfig::securityEventModel()::query()
            ->where('created_at', '<', Date::now()->subDays(AuthConfig::integer('security_log.retention_in_days')))
            ->delete();
    }

    // Someone changing their own account isn't somebody else, whichever page they do it from.
    protected function actorOf(User $user): int|string|null
    {
        $actor = Context::getHidden($this->actorKey());

        if ((! is_int($actor) && ! is_string($actor)) || (string) $actor === (string) $user->getKey()) {
            return null;
        }

        return $actor;
    }

    protected function actorKey(): string
    {
        return 'haztakki-auth.actor';
    }
}
