<?php

declare(strict_types=1);

namespace Haztakki\Auth\Database\Factories;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\DeviceSession;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

/**
 * @extends Factory<DeviceSession>
 */
class DeviceSessionFactory extends Factory
{
    /**
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'user_id' => AuthConfig::userModel()::factory(),
            'session_id' => Str::random(40),
            'ip_address' => $this->faker->ipv4(),
            'user_agent' => $this->faker->userAgent(),
            'last_activity' => Date::now()->getTimestamp(),
        ];
    }

    /**
     * A token row. The plain token is unknown, so it can only be found by its row. Use DeviceTokenService::issue() for one an application can send.
     */
    public function token(): static
    {
        return $this->state(fn (): array => [
            'session_id' => null,
            'token_hash' => hash('sha256', Str::random(64)),
            'token_key_id' => null,
            'abilities' => ['*'],
            'client_name' => 'Test app',
            'device_name' => 'Test device',
            'created_at' => Date::now(),
        ]);
    }

    public function modelName(): string
    {
        return AuthConfig::deviceSessionModel();
    }
}
