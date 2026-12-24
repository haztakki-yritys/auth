<?php

declare(strict_types=1);

namespace Haztakki\Auth\Database\Factories;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Models\OneTimeCode;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

/**
 * @extends Factory<OneTimeCode>
 */
class OneTimeCodeFactory extends Factory
{
    /**
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'user_id' => AuthConfiguration::userModel()::factory(),
            'purpose' => OneTimeCodePurpose::SmsSignIn,
            'phone' => '+358401234567',
            'code_hash' => hash('sha256', Str::random(6)),
            'attempts' => 0,
            'expires_at' => Date::now()->addMinutes(10),
        ];
    }

    public function modelName(): string
    {
        return AuthConfiguration::oneTimeCodeModel();
    }
}
