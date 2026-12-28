<?php

declare(strict_types=1);

use Haztakki\Auth\Http\Responses\PasskeyConfirmationResponse;
use Haztakki\Auth\Http\Responses\PasskeyLoginResponse;
use Haztakki\Auth\Identifiers\UlidIdentifier;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Models\ReclaimableEmail;
use Haztakki\Auth\Models\RecognisedDevice;
use Haztakki\Auth\Models\SecurityEvent;
use Haztakki\Auth\Models\SocialAccount;
use Haztakki\Auth\Notifications\AccountDeletionCancelled;
use Haztakki\Auth\Notifications\AccountDeletionScheduled;
use Haztakki\Auth\Notifications\AccountReclaimed;
use Haztakki\Auth\Notifications\ConfirmEmailChange;
use Haztakki\Auth\Notifications\EmailChangeCancelled;
use Haztakki\Auth\Notifications\EmailChanged;
use Haztakki\Auth\Notifications\Invitation;
use Haztakki\Auth\Notifications\PasskeyChanged;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Notifications\PhoneChangeCancelled;
use Haztakki\Auth\Notifications\PhoneChanged;
use Haztakki\Auth\Notifications\QueuedResetPassword;
use Haztakki\Auth\Notifications\SignInCode;
use Haztakki\Auth\Notifications\TwoFactorChanged;
use Haztakki\Auth\Notifications\TwoFactorResetReady;
use Haztakki\Auth\Notifications\TwoFactorResetRequested;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Sms\Transport\FortySixElksTransport;

return [

    /*
    |--------------------------------------------------------------------------
    | Features
    |--------------------------------------------------------------------------
    |
    | Email and password sign-in, registration, password resets,
    | and email changes are always on. A feature switched off
    | registers nothing, and its actions throw an exception.
    | Its tables are still migrated, so it can be switched
    | back on. The last five change how signing in works,
    | or give administrators more power, so they are off
    | by default. "api_tokens" lets applications sign
    | in with a token, and needs "device_sessions".
    |
    */

    'features' => [
        'passkeys' => true,
        'two_factor' => true,
        'phone' => true,
        'device_sessions' => true,
        'sign_in_alerts' => true,
        'security_log' => true,
        'email_verification' => true,
        'email_sign_in' => true,
        'invitations' => true,
        'account_deletion' => true,
        'api_tokens' => true,
        'two_factor_reset' => false,
        'trusted_devices' => false,
        'new_device_verification' => false,
        'impersonation' => false,
        'social_sign_in' => false,
    ],

    /*
    |--------------------------------------------------------------------------
    | Guard
    |--------------------------------------------------------------------------
    |
    | The session guard people sign in on, and the password broker that resets
    | their passwords. Null means the application's defaults. Set a guard
    | when the default is for someone else, such as a game's players,
    | and the broker then defaults to one for the guard's provider.
    |
    */

    'guard' => env('HAZTAKKI_AUTH_GUARD'),

    'password_broker' => env('HAZTAKKI_AUTH_PASSWORD_BROKER'),

    /*
    |--------------------------------------------------------------------------
    | Models
    |--------------------------------------------------------------------------
    |
    | The user model must extend Haztakki\Auth\Models\User. When it's null,
    | the model of the configured guard's provider is used, or else the
    | model of the "users" provider. Any other model can be swapped
    | for a subclass, and each table can be given another name.
    |
    */

    'models' => [
        'user' => null,
        'device_session' => DeviceSession::class,
        'one_time_code' => OneTimeCode::class,
        'passkey' => Passkey::class,
        'reclaimable_email' => ReclaimableEmail::class,
        'recognised_device' => RecognisedDevice::class,
        'security_event' => SecurityEvent::class,
        'social_account' => SocialAccount::class,
    ],

    'tables' => [
        'users' => 'users',
        'device_sessions' => 'device_sessions',
        'one_time_codes' => 'one_time_codes',
        'passkeys' => 'passkeys',
        'reclaimable_emails' => 'reclaimable_emails',
        'recognised_devices' => 'recognised_devices',
        'security_events' => 'security_events',
        'social_accounts' => 'social_accounts',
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
    | How users, signed-in devices, and passkeys are named outside
    | the application, in links, routes, and broadcast channels.
    | Use one of UlidIdentifier, UuidIdentifier, KeyIdentifier,
    | or SqidIdentifier, or your own class that implements
    | the Identifier contract. Set it before migrating,
    | as the migrations add the column it uses. The
    | key is always used inside the application.
    |
    */

    'identifier' => UlidIdentifier::class,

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
        'account_reclaim' => 'account.reclaim',
        'email_change_confirm' => 'email.change.confirm',
        'email_verify' => 'verification.verify',
        'identity_confirm' => 'identity.confirm',
        'invitation_accept' => 'invitation.accept',
        'login' => 'login',
        'password_confirm' => 'password.confirm',
        'password_request' => 'password.request',
        'password_reset' => 'password.reset',
        'profile' => 'profile.edit',
        'security' => 'security.edit',
        'two_factor_reset_cancel' => 'two-factor.reset.cancel',
        'two_factor_reset_complete' => 'two-factor.reset.complete',
    ],

    /*
    |--------------------------------------------------------------------------
    | Home
    |--------------------------------------------------------------------------
    |
    | Where people are sent after signing in, unless they were on their way to
    | another page. Give the name of a route, or a class that implements the
    | RedirectAfterSignIn contract when the page depends on who signs in.
    |
    */

    'home' => 'profile.edit',

    /*
    |--------------------------------------------------------------------------
    | Passkeys
    |--------------------------------------------------------------------------
    |
    | The responses laravel/passkeys gives after a passkey sign-in and after
    | a passkey confirms who someone is, and whether adding or removing a
    | passkey sends a security email. Extend the package's responses if
    | you replace them, or sign-ins and confirmations go unlogged.
    | List your Android application's certificate fingerprints
    | as assetlinks.json does, so its passkeys are accepted.
    |
    */

    'passkeys' => [
        'login_response' => PasskeyLoginResponse::class,
        'confirmation_response' => PasskeyConfirmationResponse::class,
        'notify_changes' => true,
        'android_certificate_fingerprints' => env('HAZTAKKI_AUTH_PASSKEY_ANDROID_FINGERPRINTS'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Sign in with a provider
    |--------------------------------------------------------------------------
    |
    | Providers people can sign in with, such as Apple or Google, keyed by
    | the name kept with each linked account. Each is a class that has
    | the SocialProvider contract, or an array of that class under
    | "class" and its constructor's other arguments. Signing in
    | without a linked account makes a new account for them
    | while "registration" is on. "link_verified_emails"
    | links it to the account with the same email if
    | both addresses are verified, not refusing it.
    |
    */

    'social' => [
        'providers' => [],
        'registration' => true,
        'link_verified_emails' => false,
    ],

    /*
    |--------------------------------------------------------------------------
    | Security emails
    |--------------------------------------------------------------------------
    |
    | Each email can be swapped for your own notification class. They use the
    | views below. Emails and SMS are tried up to three times, waiting each
    | delay in "retry_delays_in_seconds" in turn between tries, the last
    | one again if there are fewer. Laravel's verify and reset emails
    | are restyled to match unless switched off. Times in emails are
    | in the user's zone, else "timezone", else the application's,
    | in the email's language. Formats are Carbon's isoFormat(),
    | where LL and LLLL keep to every language's own order.
    |
    */

    'notifications' => [
        'account_deletion_cancelled' => AccountDeletionCancelled::class,
        'account_deletion_scheduled' => AccountDeletionScheduled::class,
        'account_reclaimed' => AccountReclaimed::class,
        'confirm_email_change' => ConfirmEmailChange::class,
        'email_change_cancelled' => EmailChangeCancelled::class,
        'email_changed' => EmailChanged::class,
        'invitation' => Invitation::class,
        'passkey_changed' => PasskeyChanged::class,
        'password_changed' => PasswordChanged::class,
        'phone_change_cancelled' => PhoneChangeCancelled::class,
        'phone_changed' => PhoneChanged::class,
        'reset_password' => QueuedResetPassword::class,
        'sign_in_code' => SignInCode::class,
        'two_factor_changed' => TwoFactorChanged::class,
        'two_factor_reset_ready' => TwoFactorResetReady::class,
        'two_factor_reset_requested' => TwoFactorResetRequested::class,
        'unrecognised_sign_in' => UnrecognisedSignIn::class,
    ],

    'mail' => [
        'views' => [
            'html' => 'haztakki-auth::mail.notification',
            'text' => 'haztakki-auth::mail.notification-text',
        ],
        'retry_delays_in_seconds' => [
            10,
            60,
        ],
        'customise_verify_email' => true,
        'customise_reset_password' => true,
        'timezone' => env('HAZTAKKI_AUTH_MAIL_TIMEZONE'),
        'time_format' => 'LLLL z',
        'date_format' => 'LL',
    ],

    /*
    |--------------------------------------------------------------------------
    | Email addresses
    |--------------------------------------------------------------------------
    |
    | How long the verify link and the email change link last, and how
    | long the old address has to reclaim the account after a change.
    |
    */

    'email_verification' => [
        'expiry_in_minutes' => 60,
    ],

    'email_changes' => [
        'expiry_in_minutes' => 60,
        'reclaim_expiry_in_minutes' => 60 * 24 * 7,
    ],

    /*
    |--------------------------------------------------------------------------
    | Signing in
    |--------------------------------------------------------------------------
    |
    | A failed password sign-in, and each request for a sign-in code or a
    | reset link, take at least as long as the timebox, so the response
    | time does not tell whether the email address or phone number
    | exists. A two-factor or new device challenge started by
    | the first factor lasts "challenge_expiry_in_minutes".
    |
    | With "counts_as_confirmation" on, an application that signs in with a
    | two-factor code or a passkey has confirmed it's them already, so it
    | isn't asked again until "auth.password_timeout" runs out. It's
    | for applications only, as a browser always confirms afresh.
    |
    */

    'sign_in' => [
        'timebox_in_microseconds' => 200_000,
        'challenge_expiry_in_minutes' => 10,
        'challenge_max_attempts' => 5,
        'cache_prefix' => 'sign-in',
        'counts_as_confirmation' => false,
    ],

    /*
    |--------------------------------------------------------------------------
    | Remember me
    |--------------------------------------------------------------------------
    |
    | The choices for how long "remember me" lasts, keyed by the name your
    | sign-in form sends. Null means forever, so the cookie lasts 400
    | days, the longest browsers allow, and is renewed each time it
    | signs the browser back in. "default" is used when sign-in is
    | given true. The choice is also kept in an encrypted cookie
    | of its own, named by "cookie", so the server enforces it.
    |
    */

    'remember' => [
        'choices_in_minutes' => [
            'day' => 60 * 24,
            'week' => 60 * 24 * 7,
            'month' => 60 * 24 * 30,
            'forever' => null,
        ],
        'default' => 'forever',
        'cookie' => 'remember_choice',
    ],

    /*
    |--------------------------------------------------------------------------
    | Security log
    |--------------------------------------------------------------------------
    |
    | Each sign-in, failed attempt, and security change is
    | recorded so the person can look back on it, and
    | is kept for "retention_in_days" before the
    | "haztakki:auth:prune" command removes it.
    |
    */

    'security_log' => [
        'retention_in_days' => 365,
    ],

    /*
    |--------------------------------------------------------------------------
    | Account lifecycle
    |--------------------------------------------------------------------------
    |
    | How long an invitation link lasts, how long a person who asked
    | to delete their account has to change their mind before the
    | "haztakki:auth:delete-accounts" command deletes it, and
    | how long someone who lost their two-factor application
    | waits to turn it off by email, then has to finish.
    |
    */

    'invitations' => [
        'expiry_in_days' => 7,
    ],

    'account_deletion' => [
        'grace_period_in_days' => 14,
    ],

    'two_factor_reset' => [
        'wait_in_hours' => 72,
        'completion_window_in_hours' => 24,
    ],

    /*
    |--------------------------------------------------------------------------
    | Impersonation
    |--------------------------------------------------------------------------
    |
    | An administrator who impersonates someone in an application gets a
    | handover, which the application swaps for a token before it runs
    | out. The token then lasts "expiry_in_minutes" at the longest.
    | Impersonation in a browser lasts as long as its session.
    |
    */

    'impersonation' => [
        'handover_expiry_in_seconds' => 60,
        'expiry_in_minutes' => 60,
    ],

    /*
    |--------------------------------------------------------------------------
    | Throttling
    |--------------------------------------------------------------------------
    |
    | How many attempts each limiter allows within its decay, in seconds.
    | See the rate limiting documentation for what each one counts. Set
    | "enabled" to false when the application throttles these itself.
    |
    */

    'throttle' => [
        'enabled' => true,
        'cache_prefix' => 'auth-throttle',
        'limiters' => [
            'sign_in' => [
                'max_attempts' => 5,
                'decay_in_seconds' => 60,
            ],
            'sign_in_account' => [
                'max_attempts' => 20,
                'decay_in_seconds' => 60 * 10,
            ],
            'two_factor' => [
                'max_attempts' => 5,
                'decay_in_seconds' => 60,
            ],
            'two_factor_account' => [
                'max_attempts' => 20,
                'decay_in_seconds' => 60,
            ],
            'two_factor_account_daily' => [
                'max_attempts' => 50,
                'decay_in_seconds' => 60 * 60 * 24,
            ],
            'one_time_code_requests' => [
                'max_attempts' => 3,
                'decay_in_seconds' => 60,
            ],
            'one_time_code_checks' => [
                'max_attempts' => 5,
                'decay_in_seconds' => 60,
            ],
            'phone_confirmations' => [
                'max_attempts' => 3,
                'decay_in_seconds' => 60,
            ],
            'phone_confirmations_daily' => [
                'max_attempts' => 10,
                'decay_in_seconds' => 60 * 60 * 24,
            ],
            'sms_per_number' => [
                'max_attempts' => 10,
                'decay_in_seconds' => 60 * 60 * 24,
            ],
            'sms_per_ip' => [
                'max_attempts' => 50,
                'decay_in_seconds' => 60 * 60 * 24,
            ],
            'password_reset_links' => [
                'max_attempts' => 3,
                'decay_in_seconds' => 60,
            ],
            'password_resets' => [
                'max_attempts' => 5,
                'decay_in_seconds' => 60,
            ],
            'email_changes' => [
                'max_attempts' => 3,
                'decay_in_seconds' => 60,
            ],
            'email_verifications' => [
                'max_attempts' => 3,
                'decay_in_seconds' => 60,
            ],
            'identity_confirmations' => [
                'max_attempts' => 5,
                'decay_in_seconds' => 60,
            ],
            'identity_confirmations_daily' => [
                'max_attempts' => 50,
                'decay_in_seconds' => 60 * 60 * 24,
            ],
            'email_codes_per_address' => [
                'max_attempts' => 10,
                'decay_in_seconds' => 60 * 60 * 24,
            ],
            'two_factor_reset' => [
                'max_attempts' => 3,
                'decay_in_seconds' => 60 * 60,
            ],
            'invitations' => [
                'max_attempts' => 5,
                'decay_in_seconds' => 60 * 60,
            ],
            'tokens' => [
                'max_attempts' => 30,
                'decay_in_seconds' => 60,
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Two-factor authentication
    |--------------------------------------------------------------------------
    |
    | The issuer is the name shown in authenticator apps. When it
    | is null, the application's name is used. Used codes are
    | kept in the cache under "cache_prefix" so none can be
    | used twice. "recovery_code_count" codes are made,
    | each "recovery_code_length" characters long.
    |
    */

    'two_factor' => [
        'issuer' => null,
        'cache_prefix' => 'two-factor',
        'recovery_code_count' => 8,
        'recovery_code_length' => 10,
        'qr_code' => [
            'size_in_pixels' => 192,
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
    | Trusted devices
    |--------------------------------------------------------------------------
    |
    | With the "trusted_devices" feature on, a person can skip the
    | two-factor code on a device for "trust_duration_in_days",
    | remembered by an encrypted cookie named by "cookie".
    |
    | With "counts_as_second_factor" on, a password is enough on a trusted
    | device wherever a second factor is asked for. A route can refuse
    | it with RequireSecondFactor::using(), whatever this is set to.
    |
    */

    'trusted_devices' => [
        'trust_duration_in_days' => 30,
        'cookie' => 'trusted_device',
        'counts_as_second_factor' => false,
    ],

    /*
    |--------------------------------------------------------------------------
    | Phone numbers and one-time codes
    |--------------------------------------------------------------------------
    |
    | Numbers must match "pattern". One-time codes, sent by SMS or email, have
    | "digits" digits, allow "max_attempts" guesses, and can be sent again
    | after the resend wait. SMS messages are queued and go through the
    | transport, which is 46elks unless you bind your own. They come
    | from "sender", or the application name when that is null.
    |
    */

    'phone' => [
        'pattern' => '/^\+[1-9]\d{7,14}\z/',
    ],

    'one_time_codes' => [
        'digits' => 6,
        'expiry_in_minutes' => 5,
        'resend_wait_in_seconds' => 60,
        'max_attempts' => 5,
        'cache_prefix' => 'one-time-code',
    ],

    'sms' => [
        'transport' => FortySixElksTransport::class,
        'sender' => env('HAZTAKKI_AUTH_SMS_SENDER'),

        '46elks' => [
            'url' => 'https://api.46elks.com/a1/sms',
            'username' => env('HAZTAKKI_AUTH_SMS_46ELKS_API_USERNAME'),
            'password' => env('HAZTAKKI_AUTH_SMS_46ELKS_API_PASSWORD'),
            'timeout_in_seconds' => 10,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Signed-in devices
    |--------------------------------------------------------------------------
    |
    | A device session is only rewritten once its refresh interval passes.
    | Signing a device out destroys its session in the session store, so
    | the "cookie" session driver is not supported. A sign-out notice
    | signs that session out on every request and tells the browser
    | why, for its expiry, or the session lifetime when it's null.
    | Broadcasting tells the person's open pages straight away.
    |
    */

    'device_sessions' => [
        'refresh_interval_in_seconds' => 60,
    ],

    'sign_out_notices' => [
        'cache_prefix' => 'remote-sign-out',
        'expiry_in_minutes' => null,
    ],

    'broadcasting' => [
        'enabled' => true,
        'channel' => 'users',
        'event' => 'sessions.signed-out',
    ],

    /*
    |--------------------------------------------------------------------------
    | Application tokens
    |--------------------------------------------------------------------------
    |
    | Applications sign in for a token, which shows up in the devices list. Only
    | an HMAC of each token is stored, keyed by "key", which holds 32 random
    | bytes in base64 made by the "haztakki:auth:token-key" command and
    | is never the APP_KEY. When rotating keys, put the old key in
    | "previous_keys" until no token uses it. "dpop" sets whether
    | new tokens must be bound to the application's key, and
    | is "required", "optional", or "off". A bound token
    | always needs its proof, whatever "dpop" is. A
    | token unused for "idle_expiry_in_days" ends.
    |
    */

    'tokens' => [
        'key' => env('HAZTAKKI_AUTH_TOKEN_KEY'),
        'previous_keys' => env('HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS'),
        'prefix' => 'hzt',
        'abilities' => ['*'],
        'idle_expiry_in_days' => 90,
        'max_lifetime_in_days' => null,
        'require_https' => true,
        'dpop' => 'required',
        'dpop_proof_lifetime_in_seconds' => 300,
        'dpop_nonce_lifetime_in_seconds' => 300,
        'cache_prefix' => 'device-tokens',
    ],

    /*
    |--------------------------------------------------------------------------
    | Unrecognised sign-ins
    |--------------------------------------------------------------------------
    |
    | Each browser gets a long-lived device cookie, and signing
    | in from a new device or a new country sends an email.
    | The country is looked up on countries.dev, which
    | is sent the sign-in's IP address. Set "url"
    | to null to never send it. A device unseen
    | for "retention_in_days" is forgotten by
    | the "haztakki:auth:prune" command.
    |
    */

    'recognised_devices' => [
        'cookie' => 'device_id',
        'cookie_lifetime_in_minutes' => 60 * 24 * 400,
        'alert_on_new_device' => true,
        'alert_on_new_country' => true,
        'retention_in_days' => 365,
    ],

    'countries' => [
        'url' => env('HAZTAKKI_AUTH_COUNTRY_LOOKUP_URL', 'https://countries.dev'),
        'timeout_in_seconds' => 1,
        'cache_prefix' => 'country',
        'cache_lifetime_in_minutes' => 60 * 24,
        'miss_cache_lifetime_in_minutes' => 10,
    ],

];
