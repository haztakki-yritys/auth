<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Enums\DpopMode;
use Illuminate\Http\Request;
use SensitiveParameter;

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

    // The key thumbprint comes from the request's checked DPoP proof, never its input.
    public static function fromRequest(Request $request): self
    {
        return new self(
            name: static::clean($request->input('client_name'), static::nameLength()) ?? 'App',
            platform: static::clean($request->input('client_platform'), static::versionLength()),
            version: static::clean($request->input('client_version'), static::versionLength()),
            deviceName: static::clean($request->input('device_name'), static::nameLength()),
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
            'client_name' => ['required', 'string', 'max:'.static::nameLength()],
            'client_platform' => ['nullable', 'string', 'max:'.static::versionLength()],
            'client_version' => ['nullable', 'string', 'max:'.static::versionLength()],
            'device_name' => ['nullable', 'string', 'max:'.static::nameLength()],
            'device_key' => ['nullable', 'string', 'max:'.static::deviceKeyLength()],
            'trust_key' => ['nullable', 'string', 'max:'.static::secretLength()],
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
        return is_string($value) && $value !== '' && strlen($value) <= static::secretLength() ? $value : null;
    }

    protected static function nameLength(): int
    {
        return 100;
    }

    protected static function versionLength(): int
    {
        return 50;
    }

    protected static function deviceKeyLength(): int
    {
        return 100;
    }

    protected static function secretLength(): int
    {
        return 1000;
    }
}
