<?php

declare(strict_types=1);

namespace Haztakki\Auth\Social;

use Closure;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Contracts\SocialProvider;
use Haztakki\Auth\Exceptions\UnknownSocialProviderException;
use Illuminate\Contracts\Container\Container;
use LogicException;

class SocialProviderFactory
{
    /**
     * @var array<string, Closure(Container, string): SocialProvider>
     */
    protected array $extensions = [];

    public function __construct(protected Container $container) {}

    public function make(string $name): SocialProvider
    {
        if (isset($this->extensions[$name])) {
            return $this->ensureProvider(($this->extensions[$name])($this->container, $name), $name);
        }

        $configured = $this->configured()[$name] ?? throw UnknownSocialProviderException::named($name);

        [$class, $parameters] = is_array($configured)
            ? [$configured['class'] ?? null, array_diff_key($configured, ['class' => true])]
            : [$configured, []];

        if (! is_string($class) || ! class_exists($class)) {
            throw new LogicException(sprintf('The [%s] provider in [haztakki-auth.social.providers] needs a class.', $name));
        }

        return $this->ensureProvider($this->container->make($class, ['key' => $name, ...$parameters]), $name);
    }

    /**
     * @param  Closure(Container, string): SocialProvider  $resolver
     */
    public function extend(string $name, Closure $resolver): static
    {
        $this->extensions[$name] = $resolver;

        return $this;
    }

    public function has(string $name): bool
    {
        return isset($this->extensions[$name]) || array_key_exists($name, $this->configured());
    }

    /**
     * @return list<string>
     */
    public function names(): array
    {
        return array_values(array_unique([...array_keys($this->configured()), ...array_keys($this->extensions)]));
    }

    public function displayName(string $name): string
    {
        // Sign-ins with a provider since removed from the configuration still need a name.
        return $this->has($name) ? $this->make($name)->name() : $name;
    }

    /**
     * @return array<string, mixed>
     */
    protected function configured(): array
    {
        $providers = AuthConfiguration::value('social.providers');

        return is_array($providers) ? array_filter($providers, fn (mixed $value, mixed $key): bool => is_string($key), ARRAY_FILTER_USE_BOTH) : [];
    }

    protected function ensureProvider(mixed $provider, string $name): SocialProvider
    {
        if (! $provider instanceof SocialProvider) {
            throw new LogicException(sprintf('The [%s] provider must implement [%s].', $name, SocialProvider::class));
        }

        return $provider;
    }
}
