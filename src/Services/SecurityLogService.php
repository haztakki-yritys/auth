<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\RequestDetails;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Request;

class SecurityLogService
{
    public function __construct(protected ImpersonationService $impersonationService) {}

    /**
     * @param  array<string, mixed>  $details
     */
    public function record(User $user, string $type, array $details = []): void
    {
        if (! Feature::SecurityLog->isEnabled() || ! $user->exists) {
            return;
        }

        AuthConfiguration::securityEventModel()::query()
            ->create([
                'user_id' => $user->getKey(),
                'impersonator_id' => CurrentDevice::isToken() ? null : $this->impersonationService->impersonator()?->getKey(),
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
        return AuthConfiguration::securityEventModel()::query()
            ->where('created_at', '<', Date::now()->subDays(AuthConfiguration::integer('security_log.retention_in_days')))
            ->delete();
    }
}
