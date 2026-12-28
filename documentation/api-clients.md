# Applications and API tokens

- [Introduction](#introduction)
- [Setting up](#setting-up)
- [Signing an application in](#signing-an-application-in)
- [Passkeys](#passkeys)
- [Values the application keeps](#values-the-application-keeps)
- [Calling the API](#calling-the-api)
- [When a token stops working](#when-a-token-stops-working)
- [Abilities](#abilities)
- [Signing out](#signing-out)
- [Making DPoP proofs](#making-dpop-proofs)
- [The token key](#the-token-key)
- [Configuration](#configuration)

## Introduction

A phone or desktop application signs in with the same checks as a browser, including two-factor and [new device checks](signing-in.md#new-device-checks), and gets a token instead of a session cookie. Each token is a device in the person's [devices list](devices.md), so they can see it and sign it out like any browser.

Tokens are:

- **stored as a keyed hash**, so a copy of the database can't be used to sign in,
- **bound to a key on the device** with [DPoP](https://www.rfc-editor.org/rfc/rfc9449), so a token copied off the phone is no use without the key, which never leaves it,
- **ended when they go unused** for 90 days, by a password change or reset, and by every way of signing devices out.

Requires the `api_tokens` and `device_sessions` [features](configuration.md#features).

## Setting up

1. Make a token key and keep it with your other secrets. The command prints a key and writes nothing:

   ```shell
   php artisan haztakki:auth:token-key
   ```

   ```dotenv
   HAZTAKKI_AUTH_TOKEN_KEY=base64:...
   ```

   It must be its own key. Auth refuses application tokens while it's the same as `APP_KEY`, and browsers keep working. See [The token key](#the-token-key).

2. Add a guard in `config/auth.php`:

   ```php
   'guards' => [
       'web' => ['driver' => 'session', 'provider' => 'users'],
       'token' => ['driver' => 'haztakki-token', 'provider' => 'users'],
   ],
   ```

3. Protect your API routes with it:

   ```php
   Route::middleware('auth:token')
       ->prefix('api')
       ->group(function (): void {
           Route::get('/me', fn (#[CurrentUser] User $user): User => $user);
       });
   ```

On a route with a token guard, a request that sends a token, or any request to a route guarded only by token guards, gets a `401` with a JSON body and a `WWW-Authenticate` header when it isn't let in, never a redirect to a sign-in page. On a route that also allows a browser, such as `auth:web,token`, a request with no token at all is answered as Laravel answers it for `web`. On a route for browsers only, such as `auth:web`, a token is ignored.

Tokens are only accepted over HTTPS, except in the `local` environment. Behind a proxy that ends TLS, [trust the proxy](https://laravel.com/docs/requests#configuring-trusted-proxies) so Laravel sees the request as HTTPS and on its public host, or every token is refused. A proof names the URL it's for, which is checked against the request's host, so also [trust only your own hosts](https://laravel.com/docs/requests#configuring-trusted-hosts).

Challenges, failed code counts, DPoP replay checks, and sign-out notices are kept in the application's default cache store, so every server must share one store that supports atomic `add`, such as Redis, Memcached, or the database. The `array` store, or a `file` store on each of several servers, lets a proof or a challenge be used twice. A store that evicts entries early, such as Redis with an LRU policy or Memcached, can forget a used proof before it expires, so give the cache room or use the database store.

Until the token key is set correctly, every token is refused with `invalid_token`, and every sign-in step throws a `TokenKeyException`. Check the key with `haztakki:auth:token-key:status`.

## Signing an application in

Auth registers no routes, so you write the sign-in endpoints. `SignInService::forClient()` gives you a `ClientSignInService`, which has the same methods as the browser's sign-in and returns a `ClientSignIn`:

```php
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\Client;

Route::post('/api/sign-in', function (Request $request, SignInService $signInService): array {
    $request->validate([
        ...Client::rules(),
        'email' => ['required', 'string'],
        'password' => ['required', 'string'],
        'remember' => ['nullable', 'string'],
    ]);

    return $signInService->forClient(Client::fromRequest($request))
        ->attemptPassword($request->input('email'), $request->input('password'), $request->input('remember'), $request)
        ->toArray();
});

Route::post('/api/sign-in/two-factor', function (Request $request, SignInService $signInService): array {
    $request->validate([...Client::rules(), 'challenge' => ['required', 'string'], 'code' => ['required', 'string']]);

    return $signInService->forClient(Client::fromRequest($request))
        ->completeTwoFactorChallenge($request->input('challenge'), $request->input('code'), $request, trustDevice: $request->boolean('trust_device'))
        ->toArray();
});

Route::post('/api/sign-in/device', function (Request $request, SignInService $signInService): array {
    $request->validate([...Client::rules(), 'challenge' => ['required', 'string'], 'code' => ['required', 'string']]);

    return $signInService->forClient(Client::fromRequest($request))
        ->completeDeviceVerification($request->input('challenge'), $request->input('code'), $request)
        ->toArray();
});
```

`Client::fromRequest()` reads what the application says about itself (`client_name`, `client_platform`, `client_version`, and `device_name`) and the keys it kept (`device_key`, `trust_key`). The DPoP key comes from the request's checked `DPoP` header, never from its body.

The application gets one of these back:

```json
{ "result": "two_factor_required", "challenge": "hztc_..." }
```

```json
{ "result": "device_verification_required", "challenge": "hztc_..." }
```

```json
{
  "result": "signed_in",
  "token": "hzt_...",
  "token_type": "DPoP",
  "device": "9b1d...",
  "expires_at": null,
  "abilities": ["*"],
  "device_key": "hztd_...",
  "trust_key": "..."
}
```

`trust_key` is only there when the person chose to trust this device at the two-factor step.

A challenge:

- is used once, and ends after 5 wrong codes (`sign_in.challenge_max_attempts`) or `sign_in.challenge_expiry_in_minutes`,
- ends if the password changes before it's finished,
- must be finished by the same DPoP key that started it. Another key gets `invalid_dpop_proof`.

Errors are the same validation errors the browser gets, under `email`, `password`, or `code`. A step refused by a [rate limit](rate-limiting.md#answering-applications) gets a `429` instead, with a `Retry-After` header in seconds and a `code`. The first proof an application sends has no nonce, so its first sign-in step always gets `use_dpop_nonce`. A sign-in step with a bad proof gets a `400` with `"code"` (and the OAuth `"error"`) set to `invalid_dpop_proof` or `use_dpop_nonce`, and a `DPoP-Nonce` header. Send it again with a new proof that uses that nonce.

`resendDeviceVerification($challenge)` sends the device code again. `sendPhoneCode()` and `sendEmailCode()` send a sign-in code, as they do for a browser.

The other ways to sign in have client versions too:

| Browser | Application |
|---|---|
| `attemptPhoneCode()`, `attemptEmailCode()` | the same methods on `forClient()` |
| `beginSignIn()`, after checking a first factor yourself | `beginSignIn($user, $remember, $request, FirstFactor::Custom)` on `forClient()` |
| `RegistrationService::register()` | `registerForClient($input, $client, $remember, $request, $abilities)` |
| `PasswordService::reset()` | `resetForClient($credentials, $client, $remember, $request, $abilities)` |
| `InvitationService::accept()` | `acceptForClient($user, $password, $client, $remember, $request, $abilities)` |

A reset from an application still signs every other device out. To sign in with a passkey, see [Passkeys](#passkeys). To let someone who lost their authenticator app start a [two-factor reset](two-factor-authentication.md#from-an-application), pass it the challenge.

### Remember me

The remember choice sets how long the token lasts. With no choice, or a choice that lasts forever, the token lasts until it goes unused for `tokens.idle_expiry_in_days`. See [Remember me](remember-me.md).

## Passkeys

An application signs in with a passkey, adds one, and confirms it's them with one, through Android's Credential Manager or any other WebAuthn client. Each takes two requests. The first returns `options` for Credential Manager and a `challenge`, and the second sends the `challenge` back with Credential Manager's response as `credential`. Requires the `passkeys` [feature](configuration.md#features).

### Signing in with a passkey

```php
use Haztakki\Auth\Support\PasskeyCredential;

Route::post('/api/sign-in/passkey/options', function (Request $request, SignInService $signInService): array {
    $request->validate(Client::rules());

    return $signInService->forClient(Client::fromRequest($request))
        ->passkeyOptions()
        ->toArray();
});

Route::post('/api/sign-in/passkey', function (Request $request, SignInService $signInService): array {
    $request->validate([...Client::rules(), ...PasskeyCredential::assertionRules(), 'challenge' => ['required', 'string'], 'remember' => ['nullable', 'string']]);

    return $signInService->forClient(Client::fromRequest($request))
        ->attemptPasskey($request->input('challenge'), $request->array('credential'), $request->input('remember'), $request)
        ->toArray();
});
```

```json
{ "challenge": "hztc_...", "options": { "challenge": "...", "rpId": "example.com", "userVerification": "required", "timeout": 60000 } }
```

Pass `options` to Credential Manager as the request JSON of a `GetPublicKeyCredentialOption`. `PasskeyCredential::assertionRules()` describes its response, and `registrationRules()` the response that [adds a passkey](#adding-and-removing-passkeys), field by field, as WebAuthn's JSON has them. Add them to a form request so a generator such as Scramble documents `credential` as the object it is. A passkey proves a second factor in itself, so a good one returns `signed_in` with a token, as a password and code would, never `two_factor_required`. It skips the [new device check](signing-in.md#new-device-checks), as a browser's passkey sign-in does, and cancels a pending [two-factor reset](two-factor-authentication.md#two-factor-reset). The token gets the abilities chosen when the options were made.

The challenge:

- is used once, whether or not the passkey checks out, as a WebAuthn challenge is good for one try,
- must be finished by the same DPoP key that asked for the options,
- ends after `sign_in.challenge_expiry_in_minutes`, though Credential Manager gives up after laravel/passkeys' `timeout`.

A refused passkey throws a `ValidationException` on `credential`. These steps aren't rate limited for you, so add `throttle` middleware, as laravel/passkeys' own routes have. Its `429` has no `code` unless you [give it one](rate-limiting.md#answering-applications).

### Adding and removing passkeys

`PasskeyService` adds a passkey for the person the token belongs to:

```php
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Services\PasskeyService;
use Haztakki\Auth\Support\PasskeyCredential;
use Illuminate\Container\Attributes\CurrentUser;
use Illuminate\Http\Request;
use Illuminate\Http\Response as HttpResponse;
use Illuminate\Support\Facades\Response;

Route::middleware(['auth:token', RequireSecondFactor::class])->group(function (): void {
    Route::post('/api/passkeys/options', fn (#[CurrentUser] User $user, PasskeyService $passkeyService): array => $passkeyService->registrationOptions($user)->toArray());

    Route::post('/api/passkeys', function (Request $request, #[CurrentUser] User $user, PasskeyService $passkeyService): Passkey {
        $request->validate([...PasskeyCredential::registrationRules(), 'challenge' => ['required', 'string'], 'name' => ['required', 'string', 'max:255']]);

        return $passkeyService->register($user, $request->input('challenge'), $request->input('name'), $request->array('credential'));
    });

    Route::delete('/api/passkeys/{passkey}', function (#[CurrentUser] User $user, Passkey $passkey, PasskeyService $passkeyService): HttpResponse {
        $passkeyService->delete($user, $passkey);

        return Response::noContent();
    });
});
```

Pass `options` to Credential Manager as the request JSON of a `CreatePublicKeyCredentialRequest`. Only the device that asked for the options can finish, for the same person. `RequireSecondFactor` asks the application to [confirm it's them](confirming-identity.md) first, as the browser's routes do. Adding or removing a passkey emails the person and is [logged](security-log.md), as from a browser. `delete()` refuses someone else's passkey with a `ValidationException`.

### Confirming it's them with a passkey

`IdentityConfirmationService::passkeyOptions($user)` and `confirmPasskey($user, $challenge, $credential)` work in the same two steps, and accept only the person's own passkeys. The confirmation counts as a second factor, for that application only.

### Android

Credential Manager reports an application's origin as `android:apk-key-hash:` and the SHA-256 of its signing certificate, not your web address. List each signing certificate's fingerprint, as `assetlinks.json` does:

```dotenv
HAZTAKKI_AUTH_PASSKEY_ANDROID_FINGERPRINTS=FA:C6:17:45:DC:09:03:78:...,14:6D:E9:83:...
```

Auth adds their origins to laravel/passkeys' `allowed_origins` as the application boots, beside your web origin, so passkeys made on the web work in the application and the other way round. The relying party ID stays your web domain, which must serve the [Digital Asset Links](https://developer.android.com/identity/sign-in/credential-manager#add-support-dal) file that names the application. A fingerprint that isn't 64 hexadecimal digits, colons allowed, is skipped with a warning in your log, so only passkeys from that application are refused.

## Signing in with a provider

An application signs in with Apple, Google, or another provider by sending the token from the device's own sign-in sheet to `attemptSocial()`. See [Signing in from an application](social-sign-in.md#signing-in-from-an-application).

## Values the application keeps

| Value | What it's for | Where to keep it |
|---|---|---|
| `token` | Calling the API | Encrypted storage |
| `device_key` | Recognising this install, so the [new device check](signing-in.md#new-device-checks) and sign-in alert happen once | Encrypted storage, sent as `device_key` at each sign-in |
| `trust_key` | Skipping two-factor on a [trusted device](two-factor-authentication.md#trusted-devices), when the person chose it and the `trusted_devices` feature is on. Given to an application that signed in with a proof, it only works alongside that DPoP key, so a copy is no use without the key | Encrypted storage, sent as `trust_key` at each sign-in, and [kept](#keeping-a-trust-key) when it changes the password or signs devices out |

Only keep what the response has. A `device_key` the server doesn't recognise is treated as a new device, and is remembered from then on. A missing or malformed one gets a new one back.

### Keeping a trust key

Changing the password, turning two-factor authentication on again, or signing devices out ends every trust key. Like the browser in use, the application that does it can keep its own. Send its `trust_key` with that request, and return the replacement from `TrustedDeviceService::renewedTrustKey()`:

```php
Route::middleware('auth:token')->post('/api/password', function (Request $request, #[CurrentUser] User $user, PasswordService $passwordService, TrustedDeviceService $trustedDeviceService): array {
    $passwordService->change($user, $request->input('password'));

    return ['trust_key' => $trustedDeviceService->renewedTrustKey()];
});
```

The new key lasts until the old one would have, and works with the same DPoP key. The old one stops working. `renewedTrustKey()` is null when the request sent no trust key, or one that no longer worked, while impersonating, when the application signed itself out too, as `signOutEverywhere()` does, and when every device's trust ended, as with `secureAccount()`. The application then keeps no trust key, and asks for a code at its next sign-in.

## Calling the API

Each request carries the token and a fresh DPoP proof:

```http
GET /api/me HTTP/1.1
Authorization: DPoP hzt_...
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs...
```

Every response to a request with a proof, sign-in steps included, carries the current nonce in a `DPoP-Nonce` header, so keep the last one you saw. The first request has no nonce, and a nonce gets too old, so either way the request gets `"code": "use_dpop_nonce"` and a new `DPoP-Nonce`. Make a new proof with that nonce and send the request again, once. Sign-in steps answer a DPoP error with a `400`, and API calls with a `401`.

A proof's `iat` must be within a minute ahead of the server's clock and no older than `tokens.dpop_proof_lifetime_in_seconds`, so a phone with a wrong clock gets `invalid_dpop_proof`.

With `tokens.dpop` set to `optional` and no proof at sign-in, or set to `off`, the token isn't bound and `token_type` is `Bearer`. Send it as `Authorization: Bearer hzt_...`, with no `DPoP` header.

## When a token stops working

Every refusal is JSON with a `code`:

| Status | `code` | What the application should do |
|---|---|---|
| 401 | `use_dpop_nonce` | Retry with the nonce from `DPoP-Nonce` |
| 401 | `invalid_dpop_proof` | Fix the proof. It's never right to retry the same one |
| 401 | `signed_out` | Sign in again. `reason` says why (`signed_out`, `password_changed`, `password_reset`, or `account_reclaimed`), and `note` holds a message from an administrator, if any. Only a request signed by the token's own key is told this |
| 401 | `invalid_token` | Sign in again. The token is unknown, expired, or revoked, or was sent without a proof from its key |
| 401 | `unauthenticated` | Send a token, as `DPoP` or `Bearer` in the `Authorization` header |
| 401 | `https_required` | Use HTTPS |
| 403 | `missing_ability` | The token can't do this. `ability` names what it needs |
| 403 | `two_factor_needed` | The route [requires two-factor authentication](confirming-identity.md#requiring-two-factor-authentication), so ask them to turn it on |
| 423 | `identity_confirmation_required` | [Confirm it's them](confirming-identity.md). `method` is `password` or `second_factor` |
| 429 | `too_many_attempts` | Wait for `Retry-After` seconds. Only an address that keeps sending bad tokens gets this, and a good token is never refused with it. When the block starts, Auth fires [`TokenAddressBlocked`](events.md#tokenaddressblocked) and writes a warning to your log |

Without the token's key, every token the server won't take gets the same answer, so the response never says whether a token once existed. A real token sent with a proof from another key, or with none, is recorded as `device_token_proof_failed` in its owner's [security log](security-log.md).

A route that asks for confirmation uses the `RequireSecondFactor` middleware, as Laravel's `password.confirm` needs a session. The application confirms on a token-guarded route with `IdentityConfirmationService::confirmPassword()`, `confirmTwoFactorCode()` or [`confirmPasskey()`](#confirming-its-them-with-a-passkey), and the confirmation counts for that token only.

Bad tokens are counted per address (`tokens` in the [rate limits](rate-limiting.md)). A good token is still let in from an address that's blocked, so junk sent from a shared address, such as a mobile network's, can't lock out everyone behind it.

## Abilities

Tokens can do anything by default (`tokens.abilities`). Your sign-in endpoint chooses what a token may do, never the application, and each route checks it:

```php
use Haztakki\Auth\Http\Middleware\RequireAbility;

$signInService->forClient(Client::fromRequest($request), ['drive:read', 'drive:write']);

Route::middleware(['auth:token', RequireAbility::using('drive:write')])->post('/api/files', StoreFile::class);
```

An ability is `*`, or up to 100 lowercase letters, numbers, and `:._-`, starting with a letter or number. Anything else throws an `InvalidArgumentException`. A browser session can do anything. A sign-in that needs two-factor or a new device check keeps the abilities chosen when it started, whichever endpoint finishes it.

Every guard with the `haztakki-token` driver must use a provider of the package's user model. A token never signs anyone in through a provider of another model.

## Signing out

`SignInService::signOut()` revokes the token the request came with:

```php
use Illuminate\Http\Response as HttpResponse;
use Illuminate\Support\Facades\Response;

Route::middleware('auth:token')->post('/api/sign-out', function (SignInService $signInService): HttpResponse {
    $signInService->signOut();

    return Response::noContent();
});
```

Every other way of signing out covers tokens too. These are signing a device out from the devices list, `signOutOtherDevices()`, `signOutEverywhere()`, `secureAccount()`, a password change or reset, and deleting the account. `haztakki:auth:revoke-tokens` signs out every application of one user, or of everyone. See [Commands](commands.md).

## Making DPoP proofs

A proof is a JWT signed with the device's key, made fresh for each request. Its header is exactly:

```json
{ "typ": "dpop+jwt", "alg": "ES256", "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } }
```

and its claims:

| Claim | Value |
|---|---|
| `jti` | A new random string, up to 128 characters |
| `htm` | The HTTP method, in capitals |
| `htu` | The URL without its query or fragment |
| `iat` | The time, in seconds |
| `nonce` | The last `DPoP-Nonce` the server sent |
| `ath` | The base64url SHA-256 of the token, on API calls |

Only ES256 with a P-256 key is accepted. The signature is `r` and `s`, 32 bytes each, not DER.

### Android

Make the key once, in the Android Keystore, so it can't be copied off the phone:

```kotlin
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.*
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.json.JSONObject
import java.util.UUID

object Dpop {
    private const val ALIAS = "auth-dpop"

    private fun keyPair(): KeyPair {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry)?.let {
            return KeyPair(it.certificate.publicKey, it.privateKey)
        }

        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()

        // Signing in the main Keystore is fast enough for a proof on every request. StrongBox keeps
        // the key safer but signs slowly, so use it only where that cost is fine.
        return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            .apply { initialize(spec) }
            .generateKeyPair()
    }

    fun proof(method: String, url: String, nonce: String?, token: String?): String {
        val pair = keyPair()
        val point = (pair.public as ECPublicKey).w

        val jwk = JSONObject()
            .put("kty", "EC").put("crv", "P-256")
            .put("x", b64(fixed(point.affineX.toByteArray())))
            .put("y", b64(fixed(point.affineY.toByteArray())))

        val header = JSONObject().put("typ", "dpop+jwt").put("alg", "ES256").put("jwk", jwk)
        val claims = JSONObject()
            .put("jti", UUID.randomUUID().toString())
            .put("htm", method.uppercase())
            .put("htu", url.substringBefore('?').substringBefore('#'))
            .put("iat", System.currentTimeMillis() / 1000)
        nonce?.let { claims.put("nonce", it) }
        token?.let { claims.put("ath", b64(MessageDigest.getInstance("SHA-256").digest(it.toByteArray()))) }

        val signed = b64(header.toString().toByteArray()) + "." + b64(claims.toString().toByteArray())
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(signed.toByteArray())
            sign()
        }

        return signed + "." + b64(derToRaw(der))
    }

    // An integer from the key or signature, as exactly 32 bytes.
    private fun fixed(bytes: ByteArray): ByteArray =
        if (bytes.size > 32) bytes.copyOfRange(bytes.size - 32, bytes.size)
        else ByteArray(32 - bytes.size) + bytes

    // Android signs in DER. DPoP wants r and s side by side.
    private fun derToRaw(der: ByteArray): ByteArray {
        var offset = if (der[1].toInt() and 0x80 != 0) 3 else 2
        val rLength = der[offset + 1].toInt()
        val r = der.copyOfRange(offset + 2, offset + 2 + rLength)
        offset += 2 + rLength
        val sLength = der[offset + 1].toInt()
        val s = der.copyOfRange(offset + 2, offset + 2 + sLength)

        return fixed(r) + fixed(s)
    }

    private fun b64(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
}
```

Send a proof with each sign-in step too (without `ath`), so the token is bound to the key that signed in. Uninstalling the application, or clearing its data, destroys the key, and the token with it.

## The token key

Tokens, challenges, device keys, trust keys, and DPoP nonces are all keyed with `HAZTAKKI_AUTH_TOKEN_KEY`, a random 32-byte key separate from `APP_KEY`. Auth refuses application tokens when it's the same as `APP_KEY`.

To replace it:

1. Make a new key with `haztakki:auth:token-key`.
2. Set it as `HAZTAKKI_AUTH_TOKEN_KEY`, and move the old one to `HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS` (comma-separated, newest first).
3. Each token moves to the new key the next time it's used. Challenges and nonces only use the current key, so a change ends every sign-in that's part-way through, and each application gets one `use_dpop_nonce`. `haztakki:auth:token-key:status` counts the tokens still under an older key.
4. When it shows none, or when you're ready to sign the rest out, empty `HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS`.

The same key covers device keys and trust keys. A device key moves to the new key at the application's next sign-in, but a trust key never moves. Once the old key is gone, an application that hasn't signed in since is treated as a new device, and every trust key ends, so people are asked for their two-factor code again. Keep the old key as long as you can.

Keep the key with your other secrets. Someone who has it can make trust keys and nonces, though not read the stored tokens, which are only kept as hashes. If the key leaks, don't keep the old one in `HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS`. Every token stops working at once, and every application signs in again.

## Configuration

In `config/haztakki-auth.php`, under `tokens`:

| Setting | Default | |
|---|---|---|
| `key` | `HAZTAKKI_AUTH_TOKEN_KEY` | Required. See [The token key](#the-token-key) |
| `previous_keys` | `HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS` | Keys being replaced |
| `prefix` | `hzt` | The start of each token, so secret scanners can find leaked ones. 2 to 10 lowercase letters or numbers, starting with a letter. Changing it ends every token, challenge, and device key |
| `abilities` | `['*']` | A new token's abilities, when the sign-in doesn't choose them. Set it to the least a new token needs |
| `idle_expiry_in_days` | `90` | A token unused this long stops working |
| `max_lifetime_in_days` | `null` | The longest a token can last, however it's used |
| `require_https` | `true` | Refuse tokens over plain HTTP, except in `local` |
| `dpop` | `required` | `required`, `optional` (bind a token when the application signs in with a proof), or `off` (ignore proofs at sign-in, so tokens are Bearer). A token bound before a change still needs its proofs |
| `dpop_proof_lifetime_in_seconds` | `300` | How old a proof can be |
| `dpop_nonce_lifetime_in_seconds` | `300` | How long a nonce lasts. The one before stays good too |
| `cache_prefix` | `device-tokens` | Where replayed proofs are remembered |

Keep `dpop` at `required` in production. Auth logs a warning at boot when it isn't.

The `tokens` [rate limiter](rate-limiting.md) counts bad tokens and proofs on API calls, by IP address. Sign-in steps are limited as a browser's are.
