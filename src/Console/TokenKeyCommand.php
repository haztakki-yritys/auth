<?php

declare(strict_types=1);

namespace Haztakki\Auth\Console;

use Haztakki\Auth\Support\TokenKeys;
use Illuminate\Console\Attributes\Description;
use Illuminate\Console\Attributes\Signature;
use Illuminate\Console\Command;

#[Signature('haztakki:auth:token-key')]
#[Description('Make a key for application tokens and print it, without writing it anywhere, so you can keep it with your other secrets.')]
class TokenKeyCommand extends Command
{
    public function handle(): int
    {
        $this->line(TokenKeys::generate());

        $this->components->info('Set it as HAZTAKKI_AUTH_TOKEN_KEY. When replacing a key, move the old one to HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS until "haztakki:auth:token-key:status" shows no token uses it.');

        return self::SUCCESS;
    }
}
