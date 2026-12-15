# Installation and operation

## Stage before production

Use a clean checkout of the exact target SuiteCRM version, disposable database, no production credentials or customer data, and a reviewed pinned source revision. Do not update a live vendor directory in place. Back up the host's Composer manifests, code, native configuration and data using the site's established deployment procedure.

SuiteCRM 8.10.2 automatically imports configuration under extensions/*/config. The core also scans every PHP file in extensions/* as an App\\Extension class. Keep the actual Composer package source outside extensions, and copy only the native configuration bridge into the extension directory.

From the host root, place reviewed source in local-packages/suitecrm-oidc. Install the package via Composer, preserving existing packages and checking the lock diff. For a path repository the development preview example is:

```sh
composer config platform.php 8.4.27 # only if this is the actual chosen PHP runtime
composer config repositories.librecode-oidc '{"type":"path","url":"local-packages/suitecrm-oidc","options":{"symlink":false,"versions":{"librecodecoop/suitecrm-oidc":"dev-main"}}}'
composer require 'librecodecoop/suitecrm-oidc:dev-main' --minimal-changes --no-scripts
mkdir -p extensions/LibreCodeOidc
cp -R local-packages/suitecrm-oidc/config extensions/LibreCodeOidc/
cp local-packages/suitecrm-oidc/install/routes.yaml config/routes/librecode_oidc.yaml
php bin/console cache:clear --env=prod
php bin/console debug:router --env=prod | grep lc_oidc_
php bin/console debug:firewall main --env=prod
php bin/console lc:oidc install --env=prod
```

Pin the source revision and deploy the resulting host Composer lock, not the standalone module lock. Upstream's original platform is PHP 8.1; it must match the intended real runtime. On PHP 8.4 the upstream locked lcobucci/clock 3.0.0 and lcobucci/jwt 5.3.0 need compatible versions. Resolve only the minimum necessary changes in staging; do not ignore platform/security requirements. The PHP 8.4 test runtime is based on the pinned SuiteCRM image and includes LDAP, AMQP and Redis, required by the upstream lock even if unused. GMP is not a required extension: the selected JOSE dependencies support the native PHP math implementation. Review inherited upstream security advisories.

The module's install command creates only five lc_oidc_* tables with DBAL, never changes the native users table. Do not run broad doctrine:schema:update against SuiteCRM. Install the legacy guard only after the tables exist:

```sh
mkdir -p public/legacy/custom/include/LibreCodeOidc public/legacy/custom/Extension/application/Ext/LogicHooks
cp local-packages/suitecrm-oidc/install/LegacyHook.php public/legacy/custom/include/LibreCodeOidc/
cp local-packages/suitecrm-oidc/install/legacy-logic-hook.php public/legacy/custom/Extension/application/Ext/LogicHooks/librecode_oidc.php
```

Use the native Quick Repair & Rebuild to compile the LogicHooks extension. Verify the compiled hook and actual direct legacy routes before enabling OIDC. Do not edit core files or overwrite other custom hooks. The guard checks presented native session identifiers against the same OIDC registry and blocks revoked/expired sessions on direct legacy requests that invoke the hook. Coverage of all relevant direct legacy entry points must be verified on the deployed topology; this is a release gate. The native account is looked up separately from the module tables, so differing database collations between the native users table and extension tables do not require modifying native schema.

## Configure and bind

Store config and secrets outside the webroot (example /etc/suitecrm-oidc). Use install/oidc.example.yaml as a starting point; config and secrets should be owned by the operator, readable by the application group, mode 0640 or stricter, never group writable. Generate the token encryption key with openssl rand -base64 32. Supply SUITECRM_OIDC_CONFIG as a **real process environment variable** to CLI, Symfony PHP and legacy PHP (not just a Symfony dotenv entry). Do not store secrets in Git. Preserve the key securely for as long as retained tokens are needed.

Begin with enabled: false. Configure trusted HTTPS origins exactly, including port where applicable; review discovery/token/JWKS/UserInfo/logout endpoints. Restrict DNS and network egress to trusted IdP infrastructure. Configure the reverse proxy so Symfony sees the canonical HTTPS origin. Use secure, HttpOnly, SameSite=Lax session cookies. Redact callback queries, logout redirects, authorization requests and secret-bearing bodies throughout proxy/APM logs, and apply rate limits to public OIDC endpoints. APP_DEBUG must be false in production.

Register a confidential OIDC client at your IdP: authorization_code only, PKCE S256, asymmetric signing and exact URLs:

- https://crm.example.org/oidc/callback/nextcloud
- https://crm.example.org/oidc/backchannel/nextcloud
- https://crm.example.org/oidc/logged-out

Use the actual issuer and discovery URL; Nextcloud may use index.php/.well-known/openid-configuration. Scope and group filters must match the IdP. Configure RP logout and revocation only if supported; Back-Channel Logout requires verified signed logout tokens.

Check metadata and link an existing enabled native user by immutable provider subject and native user ID:

```sh
php bin/console lc:oidc inspect nextcloud --env=prod
php bin/console lc:oidc bind nextcloud '<verified-subject>' '<native-user-id>' --env=prod
```

Do not infer subject from email or username. Existing roles/ACL/Security Groups remain unchanged. First-login creation is disabled unless a provisioning rule is explicitly configured. The extension does not bypass local TOTP. The native password login and its own external_auth_only policy remain unchanged. With a recovery account tested in a separate browser, enable OIDC in the config only after review and staging qualification. Navigate to /oidc or /oidc/login/nextcloud. The standard Angular login form is unchanged. In native mode (AUTH_TYPE=native), optionally set default_provider: nextcloud to redirect anonymous GET requests to the native CRM home route. Authenticated requests, API endpoints, native login POSTs and callbacks are not redirected. The emergency native login is available at /?native=1 even when OIDC is enabled. If the settings are missing, disabled or invalid, the native home is not redirected. For deployments opting in, copy install/native-default.example.yaml to extensions/LibreCodeOidc/config/native-default.yaml, so native logout returns to the native login instead of immediately restarting federated login. Replace any previously installed copy of this bridge when upgrading; an old /oidc logout target would restart SSO. With a default provider, /oidc also redirects directly to it, authenticated users return home, and failed authentication or the registered post-logout callback returns to /?native=1. Without a default provider, /oidc remains a chooser. Remove the optional bridge when disabling default login; the explicit native recovery URL remains available in either case. Verify the actual native recovery account, API, ordinary local logout, explicit global logout, and revoked-session paths before changing AUTH_TYPE from saml to native. Keep the old SAML settings recoverable until those tests pass.

## Optional first-login provisioning

In native authentication mode, the provider may define one provisioning rule (see the commented example in the YAML). The rule must reference an exact required IdP group, an existing active native administrator as the request-local provisioning actor, an approved native ACL role and a Security Group. The IdP subject must already be a stable lowercase username and the email must be verified. Confirm the real IdP claim semantics before opting in.

The native account creator assigns a regular external-auth-only user without a local password. Existing usernames, existing user email associations and disabled bindings are refused, not claimed or reactivated. The legacy mysqli connection must target the same database as Doctrine and the required tables, including the native cache-rebuild table, must be InnoDB; an existing users_cstm table must also be InnoDB. Native account creation, the initial ACL/Group associations and the module's identity and audit writes use a single transaction. A database advisory lock serializes this module's provisioning attempts; coordinate other native account-creation processes. Review custom user hooks and the effective permissions of the selected role and group in staging. The rule does not synchronize permissions on subsequent logins or disable the native account on group removal.

Remove the provisioning rule to stop new automatic creation. Existing linked accounts remain subject to ordinary authorization and offboarding. As with other provider configuration changes, the revision changes and invalidates existing federated sessions.

## Revocation, monitoring and rollback

Disable an association with `php bin/console lc:oidc disable nextcloud '<verified-subject>' '<expected-native-user-id>' --env=prod`. The exact provider, subject and native user ID must match the stored association; repeated disablement is safe. Its federated sessions are invalidated on the next guarded request. Native account offboarding and API credentials remain separate. Group claims are checked on reauthentication. Signed logout events revoke matching sessions and protect against replay. Native logout is local; use the explicit federated sign-out form at /oidc?signout=1 for optional remote logout/revocation (the normal /oidc entry no longer displays the form when a default provider is configured).

Schedule `php bin/console lc:oidc prune --env=prod` daily. Expired token ciphertext, attempts, replay records and old audit events are cleared. Keep session tombstones until the corresponding legacy session files are physically destroyed; deleting them prematurely can weaken the direct legacy guard. Establish a safe operator retention process before scaling.

Rollback: set enabled: false and keep the config, hook and tables. This denies existing OIDC sessions on guarded requests, retains native login and avoids deleting CRM data. Do not remove the guard/package or drop the registry until all federated native/legacy sessions have been invalidated and physically purged. No broad database rollback or global session purge without explicit operational approval.

## Optional modern MCP browser approval

For an MCP installation with the matching browser-proof implementation, use
the Symfony route `/oidc/mcp-approval`. It requires a valid, fully authenticated
federated CRM session and a current native user; the proof is not an API token.
An anonymous browser resumes this fixed route after the configured default
provider authenticates. Configure a separate Ed25519 seed file (base64 of 32
random bytes, with the same private-file permissions as other OIDC secrets).
Expose only its derived public key to the MCP server. Supply these real
process environment variables to Symfony:

- `SUITECRM_MCP_APPROVAL_CALLBACK`: exact same-origin MCP callback, e.g.
  `https://crm.example.org/suitecrm-mcp-auth/callback`.
- `SUITECRM_MCP_APPROVAL_SIGNING_KEY_FILE`: absolute path to the private seed.

A revoked or expired approval-entry session is cleared before interactive
reauthentication; other guarded requests still fail closed. Do not reuse
the OIDC encryption or provider signing keys. Redact query
parameters on both the approval route and callback. The signed identity proof
expires after 60 seconds and is bound to the exact callback and one-time MCP
state. The MCP still requires explicit review, CSRF protection, both write
gates and the actor's existing personal CRM API authorization. Existing
browser routes, native API and legacy session guards remain protected; the
new route is disabled without this configuration.

The approval proof also includes a boolean `system_admin` claim derived
only from the freshly resolved native active CRM user, not from provider
groups or browser input. The MCP may opt in to delegated review by full
system administrators. The OIDC route remains an identity/authority proof
endpoint; it does not see or execute proposal data. A fresh proof at delegated
confirmation rechecks the session and native account.
