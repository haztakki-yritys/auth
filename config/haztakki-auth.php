<?php

declare(strict_types=1);

use Haztakki\Auth\Http\Responses\PasskeyLoginResponse;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Models\RecognisedDevice;
use Haztakki\Auth\Notifications\ConfirmEmailChange;
use Haztakki\Auth\Notifications\EmailChangeCancelled;
use Haztakki\Auth\Notifications\EmailChanged;
use Haztakki\Auth\Notifications\PasskeyChanged;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Notifications\PhoneChangeCancelled;
use Haztakki\Auth\Notifications\PhoneChanged;
use Haztakki\Auth\Notifications\TwoFactorChanged;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Sms\Transport\FortySixElksTransport;

return [

    /*
    |--------------------------------------------------------------------------
    | Features
    |--------------------------------------------------------------------------
    |
    | Email and password sign-in, registration, password resets, email
    | verification and email changes are always on. Each feature here
    | can be switched off, after which it registers nothing and its
    | methods throw a FeatureDisabledException. Its tables and
    | columns are still migrated, so it can return later.
    |
    */

    'features' => [
        'passkeys' => true,
        'two_factor' => true,
        'phone' => true,
        'device_sessions' => true,
        'sign_in_alerts' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Models
    |--------------------------------------------------------------------------
    |
    | The user model must extend Haztakki\Auth\Models\User. When it is null,
    | the model of the "users" auth provider is used. Every other model can
    | be swapped for a subclass, and each table can be given another name.
    |
    */

    'models' => [
        'user' => null,
        'device_session' => DeviceSession::class,
        'one_time_code' => OneTimeCode::class,
        'passkey' => Passkey::class,
        'recognised_device' => RecognisedDevice::class,
    ],

    'tables' => [
        'users' => 'users',
        'device_sessions' => 'device_sessions',
        'one_time_codes' => 'one_time_codes',
        'recognised_devices' => 'recognised_devices',
        'passkeys' => 'passkeys',
    ],

    /*
    |--------------------------------------------------------------------------
    | Morph map
    |--------------------------------------------------------------------------
    |
    | Aliases added to the morph map for the package's own models. When it is
    | null, they point at the models configured above. Give an array to set
    | them yourself, or false to leave the morph map to the application.
    |
    */

    'morph_map' => null,

    /*
    |--------------------------------------------------------------------------
    | Identifier
    |--------------------------------------------------------------------------
    |
    | How users, signed-in devices and passkeys are shown outside the app,
    | in links, routes and broadcast channels: "id", "uuid" or "sqid".
    | The numeric key is always the internal key.
    |
    */

    'identifier' => 'id',

    /*
    |--------------------------------------------------------------------------
    | Routes
    |--------------------------------------------------------------------------
    |
    | The package registers no routes. These are the names of the
    | application's routes that redirects and emails point to.
    |
    */

    'routes' => [
        'login' => 'login',
        'profile' => 'profile.edit',
        'security' => 'security.edit',
        'password_request' => 'password.request',
        'password_reset' => 'password.reset',
        'verify_email' => 'verification.verify',
        'confirm_email_change' => 'email.change.confirm',
        'undo_email_change' => 'email.change.undo',
    ],

    /*
    |--------------------------------------------------------------------------
    | Home
    |--------------------------------------------------------------------------
    |
    | Where people are sent after signing in, unless they were on their
    | way to another page. Give the name of a route, or a class that
    | implements Haztakki\Auth\Contracts\Home when the page
    | depends on the person signing in.
    |
    */

    'home' => 'profile.edit',

    /*
    |--------------------------------------------------------------------------
    | Passkeys
    |--------------------------------------------------------------------------
    |
    | The response laravel/passkeys gives after a passkey sign-in, and whether
    | adding or removing a passkey sends a security email.
    |
    */

    'passkeys' => [
        'login_response' => PasskeyLoginResponse::class,
        'notify_changes' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Security emails
    |--------------------------------------------------------------------------
    |
    | Each email can be swapped for your own notification class. They use the
    | views below and are retried after each "backoff" in seconds. Laravel's
    | verify and reset emails are restyled to match unless switched off.
    |
    */

    'notifications' => [
        'confirm_email_change' => ConfirmEmailChange::class,
        'email_change_cancelled' => EmailChangeCancelled::class,
        'email_changed' => EmailChanged::class,
        'passkey_changed' => PasskeyChanged::class,
        'password_changed' => PasswordChanged::class,
        'phone_change_cancelled' => PhoneChangeCancelled::class,
        'phone_changed' => PhoneChanged::class,
        'two_factor_changed' => TwoFactorChanged::class,
        'unrecognised_sign_in' => UnrecognisedSignIn::class,
    ],

    'mail' => [
        'views' => [
            'html' => 'haztakki-auth::mail.notification',
            'text' => 'haztakki-auth::mail.notification-text',
        ],
        'backoff' => [
            10,
            60,
        ],
        'customise_verify_email' => true,
        'customise_reset_password' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Email addresses
    |--------------------------------------------------------------------------
    |
    | How many minutes the verify link and the email change link last, and
    | how long the old address can undo a change and take it back.
    |
    */

    'email_verification' => [
        'expire' => 60,
    ],

    'email_changes' => [
        'expire' => 60,
        'undo_expire' => 60 * 24 * 7,
    ],

    /*
    |--------------------------------------------------------------------------
    | Signing in
    |--------------------------------------------------------------------------
    |
    | A failed password sign-in, and a request for a sign-in code or a reset
    | link, take at least "timebox" microseconds, so the response time
    | doesn't tell whether the email address or number exists.
    |
    */

    'sign_in' => [
        'timebox' => 200_000,
    ],

    /*
    |--------------------------------------------------------------------------
    | Throttling
    |--------------------------------------------------------------------------
    |
    | How many attempts each limiter allows within "decay" seconds. Sign-in is
    | counted per email address and IP address, and two-factor codes per
    | account and IP address, with a higher limit for the whole account.
    | Sign-in code guesses count per number and IP address, requests
    | for sign-in codes and reset links per IP address, and texts
    | per number each day. Phone codes, email changes and email
    | verifications count per account. Set "enabled" to false
    | when the application throttles these itself.
    |
    */

    'throttle' => [
        'enabled' => true,
        'cache_prefix' => 'auth-throttle',
        'limiters' => [
            'sign_in' => [
                'max_attempts' => 5,
                'decay' => 60,
            ],
            'two_factor' => [
                'max_attempts' => 5,
                'decay' => 60,
            ],
            'two_factor_account' => [
                'max_attempts' => 20,
                'decay' => 60,
            ],
            'one_time_code_requests' => [
                'max_attempts' => 3,
                'decay' => 60,
            ],
            'one_time_code_checks' => [
                'max_attempts' => 5,
                'decay' => 60,
            ],
            'phone_codes' => [
                'max_attempts' => 3,
                'decay' => 60,
            ],
            'phone_codes_daily' => [
                'max_attempts' => 10,
                'decay' => 60 * 60 * 24,
            ],
            'texts_per_number' => [
                'max_attempts' => 10,
                'decay' => 60 * 60 * 24,
            ],
            'password_reset_links' => [
                'max_attempts' => 3,
                'decay' => 60,
            ],
            'email_changes' => [
                'max_attempts' => 3,
                'decay' => 60,
            ],
            'email_verifications' => [
                'max_attempts' => 3,
                'decay' => 60,
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Two-factor authentication
    |--------------------------------------------------------------------------
    |
    | The issuer is the name shown in authenticator apps. When it is null, the
    | app name is used. Used codes are kept in the cache under "cache_prefix"
    | so none can be used twice. A challenge started by the first factor
    | lasts "challenge_expire" minutes.
    |
    */

    'two_factor' => [
        'issuer' => null,
        'cache_prefix' => 'two-factor',
        'challenge_expire' => 10,
        'recovery_codes' => 8,
        'recovery_code_length' => 10,
        'qr_code' => [
            'size' => 192,
            'background' => [
                255,
                255,
                255,
            ],
            'foreground' => [
                45,
                55,
                72,
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Phone numbers and one-time codes
    |--------------------------------------------------------------------------
    |
    | Numbers must match "pattern". Codes have "digits" digits, last for
    | "expire" minutes, allow "max_attempts" guesses and can be sent
    | again after "resend_after" seconds. Texts are queued and go
    | through the transport, 46elks unless you bind your own.
    |
    */

    'phone' => [
        'pattern' => '/^\+[1-9]\d{7,14}$/',
    ],

    'one_time_codes' => [
        'digits' => 6,
        'expire' => 5,
        'resend_after' => 60,
        'max_attempts' => 5,
        'cache_prefix' => 'one-time-code',
    ],

    'sms' => [
        'transport' => FortySixElksTransport::class,

        '46elks' => [
            'url' => env('FORTY_SIX_ELKS_URL', 'https://api.46elks.com/a1/sms'),
            'username' => env('FORTY_SIX_ELKS_USERNAME'),
            'password' => env('FORTY_SIX_ELKS_PASSWORD'),
            'from' => env('FORTY_SIX_ELKS_FROM'),
            'timeout' => 10,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Signed-in devices
    |--------------------------------------------------------------------------
    |
    | A device session is only rewritten after "refresh_after" seconds. Signing
    | a device out destroys its session in the session store, so the "cookie"
    | session driver is not supported. A sign-out notice signs that session
    | out on every request and tells the browser why, for "expire" minutes
    | or the session lifetime when it's null. Broadcasting tells the
    | person's open pages straight away on a private channel.
    |
    */

    'device_sessions' => [
        'refresh_after' => 60,
    ],

    'sign_out_notices' => [
        'cache_prefix' => 'remote-sign-out',
        'expire' => null,
    ],

    'broadcasting' => [
        'enabled' => true,
        'channel' => 'users',
        'event' => 'sessions.signed-out',
    ],

    /*
    |--------------------------------------------------------------------------
    | Unrecognised sign-ins
    |--------------------------------------------------------------------------
    |
    | Each browser gets a long-lived device cookie, and a sign-in from a new
    | device or country sends an email. The country is looked up on
    | countries.dev, which is sent the sign-in's IP address. Set
    | "url" to null to never send it. "fallback" is returned
    | by countryCodeOrFallback() when there's no answer.
    |
    */

    'recognised_devices' => [
        'cookie' => 'device_id',
        'cookie_lifetime' => 60 * 24 * 365 * 5,
        'alert_on_new_device' => true,
        'alert_on_new_country' => true,
    ],

    'countries' => [
        'url' => env('COUNTRIES_DEV_URL', 'https://countries.dev'),
        'fallback' => 'FI',
        'timeout' => 1,
        'cache_prefix' => 'country',
        'cache_for' => 60 * 24,
        'cache_misses_for' => 10,
    ],

];
