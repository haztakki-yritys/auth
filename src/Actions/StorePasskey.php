<?php

declare(strict_types=1);

namespace Haztakki\Auth\Actions;

use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\PasswordFingerprint;
use Illuminate\Support\Facades\Lang;
use Laravel\Passkeys\Actions\StorePasskey as BaseStorePasskey;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Laravel\Passkeys\Exceptions\InvalidPasskeyException;
use Laravel\Passkeys\Passkey;
use Webauthn\CredentialRecord;

// Browsers and applications both save a new passkey here. One asked for before
// the account was secured must not be added to it afterwards.
class StorePasskey extends BaseStorePasskey
{
    public function createPasskey(PasskeyUser $user, string $name, CredentialRecord $source): Passkey
    {
        if (! $user instanceof User) {
            return parent::createPasskey($user, $name, $source);
        }

        return $user->getConnection()->transaction(function () use ($user, $name, $source): Passkey {
            if (! PasswordFingerprint::isUnchanged($user)) {
                throw InvalidPasskeyException::make(Lang::get('haztakki-auth::profile.account_changed'));
            }

            return parent::createPasskey($user, $name, $source);
        });
    }
}
