<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Enums\DpopMode;
use Illuminate\Http\Request;
use SensitiveParameter;

/**
 * An application signing in for a token: what it calls itself, and the values it was given to keep.
 */
readonly class Client
{
    public function __construct(
        public string $name,
        public ?string $platform = null,
        public ?string $version = null,
        public ?string $deviceName = null,
        #[SensitiveParameter] public ?string $deviceKey = null,
        #[SensitiveParameter] public ?string $trustKey = null,
        public ?string $dpopJkt = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'name' => $this->name,
            'platform' => $this->platform,
            'version' => $this->version,
            'deviceName' => $this->deviceName,
            'deviceKey' => $this->deviceKey === null ? null : '[hidden]',
            'trustKey' => $this->trustKey === null ? null : '[hidden]',
            'dpopJkt' => $this->dpopJkt,
        ];
    }

    /**
     * Reads a request validated with rules(). The key thumbprint comes from the request's checked DPoP proof, never its input.
     */
    public static function fromRequest(Request $request): self
    {
        return new self(
            name: static::clean($request->input('client_name'), 100) ?? 'App',
            platform: static::clean($request->input('client_platform'), 50),
            version: static::clean($request->input('client_version'), 50),
            deviceName: static::clean($request->input('device_name'), 100),
            deviceKey: static::secret($request->input('device_key')),
            trustKey: static::secret($request->input('trust_key')),
            // With DPoP off, a proof is ignored, so no token is bound to a key the server won't ask for.
            dpopJkt: DpopMode::configured() === DpopMode::Off ? null : Dpop::thumbprintFor($request),
        );
    }

    /**
     * @return array<string, list<string>>
     */
    public static function rules(): array
    {
        return [
            'client_name' => ['required', 'string', 'max:100'],
            'client_platform' => ['nullable', 'string', 'max:50'],
            'client_version' => ['nullable', 'string', 'max:50'],
            'device_name' => ['nullable', 'string', 'max:100'],
            'device_key' => ['nullable', 'string', 'max:100'],
            'trust_key' => ['nullable', 'string', 'max:1000'],
        ];
    }

    public function withDpopKey(?string $thumbprint): self
    {
        return new self($this->name, $this->platform, $this->version, $this->deviceName, $this->deviceKey, $this->trustKey, $thumbprint);
    }

    public function withoutKeptValues(): self
    {
        return new self($this->name, $this->platform, $this->version, $this->deviceName, null, null, $this->dpopJkt);
    }

    protected static function clean(mixed $value, int $length): ?string
    {
        if (! is_string($value)) {
            return null;
        }

        $value = preg_replace('/[\x00-\x1F\x7F]+/u', ' ', mb_convert_encoding($value, 'UTF-8', 'UTF-8'));

        return Strings::filled(trim(mb_substr(trim((string) $value), 0, $length)));
    }

    protected static function secret(#[SensitiveParameter] mixed $value): ?string
    {
        return is_string($value) && $value !== '' && strlen($value) <= 1000 ? $value : null;
    }
}
