# SuiteCRM OIDC

A Symfony-native OpenID Connect extension for SuiteCRM 8, maintained by LibreCode Coop. Based on the protocol and identity design of [Akaunting OIDC](https://github.com/LibreCodeCoop/akaunting-oidc), commit a8bca4b.

**Development preview. Do not deploy before independent review and staging qualification.** The extension integrates with the SuiteCRM 8.10.2 main Symfony firewall using AbstractAuthenticator, SelfValidatingPassport, native UserRepository and LoginSuccessEvent. It does not modify the CRM core or create a parallel password database.

## Implemented

- Multiple confidential providers, discovery, exact HTTPS origins, PKCE S256, state/nonce, asymmetric token verification, issuer/audience/azp/time/at_hash checks, UserInfo subject verification, groups and optional ACR/authentication age.
- Explicit issuer + sub to native SuiteCRM user ID associations. Existing native permissions, ACL, Security Groups and records stay authoritative. No email-based account takeover.
- Optional first-login creation of a non-admin external-auth-only native account with one explicitly configured local role and Security Group. Disabled by default; existing bindings are never reassigned.
- Native Symfony session migration, session lifetime and local revocation, signed Back-Channel Logout with replay and in-flight logout protection, optional RP-Initiated Logout and token revocation.
- Deployment-owned configuration with secret files, encrypted retained tokens, epoch timestamps, additive idempotent tables, audit, CLI administration and metadata diagnostics.
- Direct login at / and /oidc when a default provider is configured; chooser for other deployments, native recovery and explicit federated sign-out remain available.
- Legacy session guard via the supported application LogicHooks extension mechanism.

## Installation

See [installation and operations](docs/installation.md), [security and release gates](docs/security.md) and [Portuguese documentation](docs/pt-BR.md).

PHP 8.4 or later in the PHP 8 series, Symfony 6.4, Doctrine DBAL 3 / ORM 2.20, tested against the pinned upstream SuiteCRM 8.10.2 source. Use the module's lock only for standalone tests; the host owns its own Composer lock.

```sh
composer install
composer audit --locked --abandoned=report
composer test
```

Run `sh tests/run-core-smoke.sh` for a disposable upstream container compilation, route/firewall/event and additive schema test. The unit suite uses a synthetic RSA-signing IdP, SQLite and the real Symfony AuthenticatorManager/SessionStrategyListener, with native user and legacy session test doubles. The core smoke test verifies actual SuiteCRM DI, routes, firewall and event ordering; a disposable MariaDB installation also exercises native JIT creation, repeat use, denial and rollback. It does not yet qualify a real installed CRM browser session. Production qualification must include both modern and legacy browser routes.

## Explicit limits

No automatic permission/group synchronization, Angular login screen integration or graphical admin settings in this preview. Native accounts with locally enabled TOTP are denied by OIDC until the combined native-MFA flow is validated. CLI administration and the dedicated OIDC chooser are deliberate initial boundaries. No SAML migration/deployment is included.

AGPL-3.0-or-later. Independent extension, not an official SuiteCRM product.
