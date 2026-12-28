<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures;

use Illuminate\Database\Eloquent\Factories\Attributes\UseModel;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

/**
 * @extends Factory<User>
 */
#[UseModel(User::class)]
class UserFactory extends Factory
{
    /**
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'name' => $this->faker->name(),
            'email' => $this->faker->unique()->safeEmail(),
            'email_verified_at' => Date::now(),
            'password' => Hash::make('password'),
            'remember_token' => Str::random(10),
        ];
    }

    public function unverified(): static
    {
        return $this->state(fn (): array => [
            'email_verified_at' => null,
        ]);
    }

    public function withoutEmail(): static
    {
        return $this->state(fn (): array => [
            'email' => null,
            'email_verified_at' => null,
        ]);
    }

    public function withPhone(string $phone = '+358401234567'): static
    {
        return $this->state(fn (): array => [
            'phone' => $phone,
            'phone_verified_at' => Date::now(),
        ]);
    }

    public function withTwoFactor(string $secret = 'TESTSECRET234567'): static
    {
        return $this->state(fn (): array => [
            'two_factor_secret' => Crypt::encryptString($secret),
            'two_factor_recovery_codes' => Crypt::encryptString(json_encode([
                'recovery-code-1',
                'recovery-code-2',
            ], JSON_THROW_ON_ERROR)),
            'two_factor_confirmed_at' => Date::now(),
        ]);
    }
}
