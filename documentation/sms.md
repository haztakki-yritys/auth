# SMS

- [Introduction](#introduction)
- [Sending SMS messages](#sending-sms-messages)
    - [46elks](#46elks)
- [Using another provider](#using-another-provider)
- [Codes and numbers](#codes-and-numbers)

## Introduction

Auth sends sign-in codes, phone confirmation codes, and invitations by SMS. Requires the `phone` [feature](configuration.md#features).

## Sending SMS messages

Codes are sent by SMS from the queue. Set the sender name (up to 11 characters) or a number you own:

```dotenv
HAZTAKKI_AUTH_SMS_SENDER=MyApp
```

It defaults to your application's name.

### 46elks

SMS messages go through [46elks](https://46elks.com) by default. Add your API username and password, from your 46elks dashboard:

```dotenv
HAZTAKKI_AUTH_SMS_46ELKS_API_USERNAME=u1234567890abcdef
HAZTAKKI_AUTH_SMS_46ELKS_API_PASSWORD=
```

## Using another provider

Implement `Haztakki\Auth\Contracts\SmsTransport`:

```php
<?php

declare(strict_types=1);

namespace App\Sms;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Contracts\SmsTransport;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Http;

final class ExampleTransport implements SmsTransport
{
    public function send(string $to, string $message): void
    {
        Http::withToken(Config::string('services.example.token'))
            ->post('https://api.example.com/messages', [
                'from' => AuthConfiguration::smsSender(),
                'to' => $to,
                'body' => $message,
            ])
            ->throw();
    }
}
```

`AuthConfiguration::smsSender()` returns the sender you set with `HAZTAKKI_AUTH_SMS_SENDER`, or your application's name. Throw an exception when sending fails, so the queued job fails and can be retried.

Then set it in the configuration:

```php
'sms' => [
    'transport' => App\Sms\ExampleTransport::class,
],
```

## Codes and numbers

- Numbers must be in international format, such as `+358401234567`, matching `phone.pattern`.
- `one_time_codes` sets how many digits a code has, how many minutes it lasts, how many guesses it allows, and how many seconds before it can be sent again.
- Each code works once, even when two requests use it at the same moment.
- SMS messages to each number are [rate limited](rate-limiting.md) per day.
- A message is written in the recipient's language when your user model implements Laravel's `HasLocalePreference`, as emails are. Otherwise a code comes in the language of the request that asked for it, and an [invitation](invitations.md#inviting-by-sms) in your application's `app.locale`, never the inviter's.
- Messages come from `sms.php` in the package's [language files](customising.md#language-files), such as `haztakki-auth::sms.invitation`, where you can translate them or change their English.
