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
    /**
     * @param  list<string>  $devices
     */
    public function __construct(
        public string $userIdentifier,
        public array $devices,
    ) {}

    /**
     * Tells the person's open pages which devices were signed out, once the
     * response has gone out. It names them by their identifiers, never by
     * session ID, so each page compares them with its own device.
     *
     * @param  list<string>  $devices
     */
    public static function announce(User $user, array $devices): void
    {
        if (! AuthConfig::boolean('broadcasting.enabled') || $devices === []) {
            return;
        }

        $event = App::make(static::class, [
            'userIdentifier' => $user->identifier(),
            'devices' => $devices,
        ]);

        defer(function () use ($event): void {
            static::deliver($event);
        }, 'sessions-signed-out-' . $event->userIdentifier . '-' . implode(',', $devices));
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

    /**
     * @return array{devices: list<string>}
     */
    public function broadcastWith(): array
    {
        return [
            'devices' => $this->devices,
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
