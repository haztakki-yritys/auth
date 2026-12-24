<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\User;
use Illuminate\Broadcasting\PrivateChannel;
use Illuminate\Contracts\Broadcasting\ShouldBroadcastNow;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Broadcast;
use Illuminate\Support\Facades\Exceptions;
use Throwable;

use function Illuminate\Support\defer;

class SignOutBroadcast implements ShouldBroadcastNow
{
    /**
     * @param  list<string>  $devices
     */
    public function __construct(
        public string $userIdentifier,
        public array $devices,
    ) {}

    /**
     * @param  list<string>  $devices
     */
    public static function announce(User $user, array $devices): void
    {
        if (! AuthConfiguration::boolean('broadcasting.enabled') || $devices === []) {
            return;
        }

        $event = App::make(static::class, [
            'userIdentifier' => $user->identifier(),
            'devices' => $devices,
        ]);

        defer(function () use ($event): void {
            static::deliver($event);
        }, 'sessions-signed-out-'.$event->userIdentifier.'-'.implode(',', $devices));
    }

    /**
     * @return list<PrivateChannel>
     */
    public function broadcastOn(): array
    {
        return [
            new PrivateChannel(AuthConfiguration::string('broadcasting.channel').'.'.$this->userIdentifier),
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
        return AuthConfiguration::string('broadcasting.event');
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
