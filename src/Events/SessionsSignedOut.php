<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Illuminate\Broadcasting\PrivateChannel;
use Illuminate\Contracts\Broadcasting\ShouldBroadcastNow;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Broadcast;
use Illuminate\Support\Facades\Exceptions;
use Throwable;

use function Illuminate\Support\defer;

class SessionsSignedOut implements ShouldBroadcastNow
{
    public function __construct(public string $userIdentifier) {}

    /**
     * Asks the person's open browsers to check their session once the response
     * has gone out. It carries no session IDs, so each browser finds out on
     * its next request whether it was the one signed out.
     */
    public static function announce(User $user): void
    {
        if (! AuthConfig::boolean('broadcasting.enabled')) {
            return;
        }

        $event = App::make(static::class, [
            'userIdentifier' => $user->identifier(),
        ]);

        defer(function () use ($event): void {
            static::deliver($event);
        }, 'sessions-signed-out-' . $event->userIdentifier);
    }

    /**
     * @return list<PrivateChannel>
     */
    public function broadcastOn(): array
    {
        return [
            new PrivateChannel(AuthConfig::string('broadcasting.channel') . '.' . $this->userIdentifier),
        ];
    }

    public function broadcastAs(): string
    {
        return AuthConfig::string('broadcasting.event');
    }

    protected static function deliver(self $event): void
    {
        try {
            Broadcast::event($event);
        } catch (Throwable $exception) {
            Exceptions::report($exception);
        }
    }
}
