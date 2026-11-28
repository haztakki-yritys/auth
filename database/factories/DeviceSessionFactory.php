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
    protected $model = DeviceSession::class;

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

    public function modelName(): string
    {
        return AuthConfig::deviceSessionModel();
    }
}
