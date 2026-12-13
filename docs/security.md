# Security and release gate

The module is a confidential OIDC relying party, not an IdP or a certified OIDC implementation. The OIDC protocol client and JOSE libraries are reused from the Akaunting implementation with SuiteCRM-specific configuration and storage. No implicit/hybrid flow, refresh tokens, offline_access or auto-link by email.

Trust boundaries:

- Operator-owned HTTPS origin allowlist, canonical base URL, protected secret files. The HTTP client checks every endpoint, forbids redirects, verifies TLS and bounds requests. Trusted DNS and network egress are separate deployment responsibilities.
- Browser-bound state is consumed atomically in a DB row; nonce/PKCE verifier stay in the native server-side session. ID token issuer, audience, signature, time, nonce, at_hash, optional max_age and ACR are checked. UserInfo is subject-bound. Required groups are exact match. IdP roles cannot create local admin privileges.
- Native immutable account ID is bound to issuer/subject. Duplicate bindings are rejected. The actual native repository validates the same username and active non-deleted account; portal/group accounts and locally TOTP-enabled accounts are denied. Native ACL and API remain independent.
- Native Symfony session strategy migrates session IDs; module listener runs after native login listener. Registry tracks native session hash, binding, provider configuration revision and epoch expiry. Revocation and scope of signed logout events are checked; a logout event arriving before session creation blocks an older login. A replay cannot revoke a later token. Token ciphertext is retained only for configured logout functions.
- The legacy guard must be installed and compiled. SuiteCRM has direct PHP entry points which can bypass the Symfony firewall. The guard checks presented cookies/MSID against the same registry, but complete coverage and session regeneration behavior on all real legacy paths is not yet qualified. Native session cleanup is called when invalidating a Symfony OIDC session. Keep tombstones until physical sessions are destroyed.
- Admin is currently CLI-only, relying on OS authorization. No native UI permission change, automatic role/group synchronization or direct email binding. Optional JIT requires an explicit allowed group, verified email, stable canonical subject and approved local role and Security Group. It creates only external-auth-only non-admin accounts; the configured native administrator is used only as a request-local actor, not as the logged-in user. The adapter rejects conflicts, checks initial assignments and rolls back on failure in the supported transactional native database.
- Do not log client secrets, authorization codes, access/ID tokens or raw upstream exception details. Audit stores bounded reason codes, IDs and epoch timestamps. Redact proxy/access logs and rate-limit public endpoints.

Before production independently review the entire authentication boundary and test the actual installed SuiteCRM, including:

1. Real Nextcloud/Authentik with a dedicated client and user, browser session and CSRF integration, correct callback and cookies.
2. Actual native login events, user preferences, ACL and Security Groups, modern and direct legacy access, account disable, session regeneration/expiry, local and federated logout/replay, legacy cookie/MSID rejection.
3. SAML coexistence and recovery with native login; native TOTP handling; API/MCP unaffected.
4. Real MariaDB/MySQL schema and concurrent callbacks/logout; audit/cleanup and backup/rollback.
5. Native login-page frontend integration, if desired; admin UI requires separate design and tests. For JIT, independently verify actual claims, permissions, custom hooks, concurrent native account creation, and password recovery behavior.

The tests use real Symfony authentication components and actual upstream configuration compilation, plus native account creation and forced rollback against disposable SuiteCRM/MariaDB. Login tests still use a synthetic IdP and mocked legacy/user objects. Do not call these full CRM end-to-end tests. Inherited SuiteCRM Composer advisories must be assessed independently. A green isolated module suite is not a production security review.
