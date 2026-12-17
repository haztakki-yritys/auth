# Contributing

- [Introduction](#introduction)
- [Setting up](#setting-up)
- [Checks](#checks)
- [Writing documentation](#writing-documentation)
- [Environment variables](#environment-variables)
- [Security](#security)

## Introduction

This page covers working on Auth itself, from setting up to the checks to run and the conventions to follow.

## Setting up

```bash
git clone https://github.com/haztakki-yritys/auth.git
cd auth
composer install
```

The tests use SQLite in memory, so there's nothing else to set up.

## Checks

Run all three before opening a pull request:

```bash
composer test
composer types:check
composer lint
```

- `composer test` runs the Pest suite.
- `composer types:check` runs PHPStan.
- `composer lint` fixes code style with Pint.

## Writing documentation

The documentation lives in `documentation/`. Keep each page short and about one thing, link to other pages rather than repeating them, and make sure every example works as written.

## Environment variables

When adding a setting, only read it from the environment if it's a secret, or usually differs between deployments. Everything else belongs in the configuration alone.

- Start every variable with `HAZTAKKI_AUTH_`, and SMS ones with `HAZTAKKI_AUTH_SMS_`.
- Keep settings every SMS provider shares generic, such as `HAZTAKKI_AUTH_SMS_SENDER`.
- Put credentials under the provider's name, using its own wording, such as `HAZTAKKI_AUTH_SMS_46ELKS_API_USERNAME`.
- Add `HAZTAKKI_AUTH_SMS_PROVIDER` only once there's a second built-in provider to choose between.
- List each new variable in [Configuration](configuration.md#environment-variables).

## Security

Please don't open an issue for a security vulnerability. See [SECURITY.md](../SECURITY.md).
