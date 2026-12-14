# Authentication Review Reference

Use this file to establish who can obtain an identity, how that identity is verified, and whether it stays trustworthy from the authentication boundary through every service, queue, and worker. What an identity may *do* belongs in [authorization.md](authorization.md).

**Conventions.** `PSC-…` means the deterministic scanner raises candidates for the check; verify each one, because scanner output is a lead and not a finding. **Semantic review** means the scanner does not cover the check, so you must trace it manually. Before reporting a missing control, rule out other enforcement layers: gateway or ingress auth, global middleware/guards/hooks, framework defaults, platform auth (ALB, IAP, App Service), service-mesh mTLS, ORM scopes, and database row-level security. Express residual doubt as confidence, never as silence.

## Contents

1. [Identity inventory](#identity-inventory)
2. [JWT validation](#jwt-validation)
3. [Session management and CSRF](#session-management-and-csrf)
4. [Token handling](#token-handling)
5. [Token overload, lifetime, and offboarding (PSC-TOKEN-001…009)](#token-overload-lifetime-and-offboarding-psc-token-001009)
6. [OAuth and OIDC flows](#oauth-and-oidc-flows)
7. [Credentials and secrets](#credentials-and-secrets)
8. [Password storage and policy](#password-storage-and-policy)
9. [Brute force, enumeration, timing](#brute-force-enumeration-timing)
10. [Service and machine authentication](#service-and-machine-authentication)
11. [Identity tracing and propagation](#identity-tracing-and-propagation)
12. [Authentication bypass](#authentication-bypass)
13. [CORS with credentials](#cors-with-credentials)
14. [Webhooks](#webhooks)
15. [Agent and workload identity](#agent-and-workload-identity)
16. [Authentication review checklist](#authentication-review-checklist)

## Identity inventory

**Semantic review.** Build the inventory before judging any single path. Alternative login paths are the classic bypass ([CWE-288](https://cwe.mitre.org/data/definitions/288.html)): the main login has MFA and rate limits, while the legacy, mobile, or "temporary" path does not.

**What to look for.** Record `mechanism | entrypoint | verifier | identity produced | MFA? | rate-limited? | session regenerated?` for each of:
- Password login, registration, reset, email change, magic links, OTP/SMS, "remember me"; SSO callbacks (OIDC via `openid-client`, Authlib, Auth.js; SAML ACS via `@node-saml/node-saml`, `python3-saml`, `djangosaml2`); MFA enrollment, verification, and recovery codes; passkeys (`@simplewebauthn/server`, `py_webauthn`).
- API keys, personal access tokens, service tokens, client credentials, mTLS, signed URLs, webhook signatures.
- Side entrypoints: WebSocket upgrades, GraphQL context and subscriptions, tRPC/gRPC procedures, queue consumers, cron/workers, CLI/admin scripts, Django management commands, Next.js Server Actions and `pages/api`, mobile and legacy APIs (`/m/`, `/v1/`), impersonation ("login as"), test-login helpers, seeded users, debug routes.
```ts
// vulnerable: a full session exists before the second factor is checked; other routes only test userId
req.session.userId = user.id; req.session.mfaPending = true;
// fixed: a distinct pre-MFA key that requireAuth ignores; promote only after OTP verification
req.session.preMfaUserId = user.id;
```

**How to verify.** For every path, confirm the same assurance as the primary login: credential verification, MFA wherever it is required anywhere (including API-token minting), rate limiting, session regeneration, and an audit event (ASVS v5.0.0-16.3.1).
- **OIDC:** key accounts by (`iss`, `sub`), never by `email` alone, because `sub` is unique only per issuer. Auto-linking on an unverified or mutable `email` enables account takeover, so require `email_verified` and an explicit linking step. **SAML:** require signed assertions (node-saml `wantAssertionsSigned: true`), validate Audience, Recipient, `NotOnOrAfter`, and `InResponseTo`, and never extract claims with regex (signature wrapping).
- **Passkeys:** verify a single-use server-stored challenge, the origin, the RP ID, and the user-verification flag when the passkey counts as MFA. **Reset and magic links** ([CWE-640](https://cwe.mitre.org/data/definitions/640.html)): tokens are ≥128-bit random, stored hashed, single-use, short-lived, and bound to the account; links come from a configured base URL (never the `Host` header); a reset revokes existing sessions.

**Common false positives.** CLI and management scripts that need shell or DB access sit outside the network attack surface; report them only if an HTTP endpoint exposes them.

## JWT validation

Rules: `PSC-AUTHN-001`, `PSC-AUTHN-002`, `PSC-AUTHN-003`, `PSC-AUTHN-016`, `PSC-AUTHN-020`. Standards: [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html), [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html), [CWE-347](https://cwe.mitre.org/data/definitions/347.html).

| Check | Requirement | Standard | Coverage |
|---|---|---|---|
| Signature | Verify before reading any claim; `decode` is not verification | RFC 8725 §3.3, ASVS v5.0.0-9.1.1 | `PSC-AUTHN-001` |
| Algorithm | Explicit allowlist, one family per key; reject `none` | §3.1, §3.2, ASVS v5.0.0-9.1.2 | `PSC-AUTHN-002` |
| Key source | Pinned keys or the JWKS of an allowlisted issuer; ignore `jku`, `x5u`, embedded `jwk`; `kid` selects only within that set | §3.10, ASVS v5.0.0-9.1.3 | **Semantic review** |
| `exp`/`nbf` | Issued, required, checked with seconds of leeway | ASVS v5.0.0-9.2.1 | `PSC-AUTHN-003`, `PSC-AUTHN-016` |
| `aud` | Equals this service's identifier | §3.9, ASVS v5.0.0-9.2.3 | `PSC-AUTHN-003` |
| `iss` | Exact match against an allowlist (ASVS has no dedicated `iss` requirement) | §3.8 | `PSC-AUTHN-003` (partial) |
| `typ` | Token kinds distinguishable (`at+jwt` access tokens); ID tokens rejected as API tokens | §3.11, RFC 9068, ASVS v5.0.0-9.2.2 | **Semantic review** |

**What to look for: library pitfalls.**
- **jsonwebtoken:** `jwt.decode()` never verifies. v9 `verify()` rejects unsigned tokens unless `none` is allowed, derives default `algorithms` from the key type, checks `audience`/`issuer` only when passed, and skips `exp` with `ignoreExpiration: true`. Versions below 9.0.0 are affected by [CVE-2022-23540](https://nvd.nist.gov/vuln/detail/CVE-2022-23540) (signature bypass with no algorithms and a falsy key), CVE-2022-23541 (RS→HS forgery), and CVE-2022-23539 (legacy key types). CVE-2022-23529 was rejected, so do not cite it. NestJS `JwtService.decode()` does not verify either; use `verifyAsync()`.
- **jose (panva):** `decodeJwt()` does not validate. `jwtVerify(token, key, { issuer, audience, algorithms, typ, requiredClaims, maxTokenAge })` does, and never accepts `none`.
- **PyJWT 2.x:** `algorithms=` is required to verify. `options={"verify_signature": False}` disables every check, and `verify_aud: False` disables the audience check. A token carrying `aud` with no `audience=` passed raises `InvalidAudienceError`, but a token *without* `aud` passes unless `aud` is in `options={"require": [...]}`. `exp` is checked only when present unless required.
- **python-jose:** `jwt.decode(token, key)` with `algorithms=None` applies no restriction. [CVE-2026-85394](https://github.com/advisories/GHSA-3qf3-8w2g-rqmx) (HS256 forgery with DER public keys) affects ≤3.5.0 and has **no fix**; the library is effectively unmaintained (CVE-2024-33663/33664 were fixed in 3.4.0). Recommend migrating to PyJWT or joserfc/Authlib; until then, always pass a single-family `algorithms=`.
- **Key confusion:** an allowlist mixing `HS*` with `RS*`/`ES*` for the same key lets an attacker HMAC-sign with your public key. A `kid` that reaches a file path or SQL query is an injection vector.
```ts
const user = jwt.decode(bearer);                                     // vulnerable: no verification
const claims = jwt.verify(bearer, process.env.JWT_SECRET || 'dev');  // vulnerable: any aud/iss, fallback secret
const claims = jwt.verify(bearer, publicKey, { algorithms: ['RS256'], issuer: ISSUER, audience: 'api://billing' }); // fixed
```
```ts
// vulnerable (multi-issuer, jose): key location taken from the unverified token
const jwks = createRemoteJWKSet(new URL(`${decodeJwt(token).iss}/.well-known/jwks.json`));
// fixed: the issuer→JWKS map is configuration; unknown issuers are rejected before any fetch
const iss = decodeJwt(token).iss;
const jwks = iss ? TRUSTED_JWKS.get(iss) : undefined;
if (!jwks) throw new UnauthorizedError();
const { payload } = await jwtVerify(token, jwks, { issuer: iss, audience: API_AUD, algorithms: ['RS256'] });
```
```py
claims = jwt.decode(token, options={"verify_signature": False})       # vulnerable (PyJWT)
claims = jwt.decode(token, key, algorithms=["HS256", "RS256"])        # vulnerable: mixed families
claims = jwt.decode(token, public_key, algorithms=["RS256"], audience="api://billing",   # fixed
                    issuer=ISSUER, options={"require": ["exp", "iss", "aud", "sub"]})
```

**How to verify.** Find the single verification function and confirm that *every* token-consuming path uses it: HTTP, WebSocket, GraphQL context, workers, and MCP ([mcp-security.md](mcp-security.md)). Read options at the call site *and* in wrapper defaults (passport-jwt `ignoreExpiration`, `algorithms`, `issuer`, `audience`). Confirm JWKS keys are cached, refreshed on an unknown `kid`, and fetched only from configured URLs. If a gateway verifies tokens, confirm the service is unreachable around it ([Identity tracing](#identity-tracing-and-propagation)). Tokens minted without `exp` (`jwt.sign(payload, key)` without `expiresIn`, `jwt.encode` without `exp`) are `PSC-AUTHN-016`.

**Common false positives.** `decode()` used for logging or routing *after* a separate `verify()`. OIDC Core allows TLS server validation in place of a signature check for an ID token received directly from the token endpoint, though `aud`, `exp`, and `nonce` must still be checked. Test fixtures.

## Session management and CSRF

Rules: `PSC-AUTHN-006` (cookie attributes; CWE-614, CWE-1004, CWE-1275), `PSC-AUTHN-018` (no regeneration at login; [CWE-384](https://cwe.mitre.org/data/definitions/384.html)), `PSC-AUTHN-007` (CSRF disabled; CWE-352). Cookies: ASVS v5.0.0-3.3.1 (`Secure`), v5.0.0-3.3.2 (`SameSite`), v5.0.0-3.3.3 (`__Host-`), v5.0.0-3.3.4 (`HttpOnly`). Lifecycle: ASVS V7 and the [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

**What to look for: defaults.**
- **express-session:** `httpOnly: true`, `secure: false`, `sameSite: false`, and a MemoryStore that is not for production. **Django:** `SESSION_COOKIE_SECURE=False`, `CSRF_COOKIE_SECURE=False`, `SESSION_COOKIE_HTTPONLY=True`, SameSite `Lax`, a two-week `SESSION_COOKIE_AGE`. **Flask:** `SESSION_COOKIE_SECURE=False`, `SESSION_COOKIE_SAMESITE=None`.
- Signed cookie-only sessions (Flask's default, Starlette `SessionMiddleware` with `https_only=False` by default, Auth.js JWT sessions without an adapter) cannot be revoked server-side without extra state.
```ts
app.use(session({ secret: 'keyboard cat' }));   // vulnerable: no Secure/SameSite, MemoryStore, literal secret
app.set('trust proxy', 1);                       // fixed: `secure` cookies behind a TLS-terminating proxy
app.use(session({
  name: '__Host-sid', secret: requireEnv('SESSION_SECRET'), store: redisStore, resave: false, saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax', path: '/', maxAge: 8 * 3600 * 1000 },
}));
```

**Fixation (`PSC-AUTHN-018`, ASVS v5.0.0-7.2.4).** Issue a new session ID at login and at every privilege change. Passport below 0.6.0 does not regenerate ([CVE-2022-25896](https://nvd.nist.gov/vuln/detail/CVE-2022-25896)). From 0.6.0, `req.login()`/`req.logout()` regenerate, but `keepSessionInfo: true` opts out of discarding pre-login session data, so review what survives (an attacker-planted `returnTo` or tenant, for example).
```ts
req.session.regenerate((err) => {          // fixed (hand-rolled Express login)
  if (err) return next(err);
  req.session.userId = user.id;
  req.session.save((e) => (e ? next(e) : res.redirect('/')));
});
```
```py
request.session["user_id"] = user.pk   # vulnerable (Django): keeps the pre-auth session key
login(request, user)                   # fixed: django.contrib.auth.login cycles the session key
```

**Timeouts and re-authentication (Semantic review).** Require server-side idle and absolute timeouts (ASVS v5.0.0-7.3.1, v5.0.0-7.3.2). [NIST SP 800-63B-4](https://csrc.nist.gov/pubs/sp/800/63/b/4/final) reauthentication limits: AAL2 ≤24 h overall and ≤1 h of inactivity; AAL3 ≤12 h overall and ≤15 min of inactivity. Require re-authentication before email, password, or MFA changes (ASVS v5.0.0-7.5.1). "Remember me" tokens are long-lived credentials: random, hashed at rest, rotated on use, and revocable.

**Logout and invalidation (Semantic review, ASVS v5.0.0-7.4.1, v5.0.0-7.4.2).** Logout must destroy server-side state (`req.session.destroy`, Django `logout()`), not just clear the cookie. Disabling an account or resetting its password must end its sessions and refresh tokens. JWT revocation options: a short access-token TTL with revocable refresh tokens; a `jti` denylist kept until `exp`; a per-user `token_version` claim compared on each (or each sensitive) request; refresh-token revocation at the authorization server (RFC 7009).

**CSRF (`PSC-AUTHN-007`, ASVS v5.0.0-3.5.1, v5.0.0-3.5.3, v5.0.0-10.2.1).** Every cookie-authenticated state change needs SameSite plus a token or an `Origin`/`Sec-Fetch-Site` check ([OWASP CSRF Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)). `SameSite=Lax` stops neither same-site (sibling subdomain) attacks nor state-changing GET routes.
```py
@csrf_exempt                                  # vulnerable on a cookie-authenticated state change
def transfer(request): ...
class CsrfExemptSessionAuthentication(SessionAuthentication):
    def enforce_csrf(self, request): return   # vulnerable: DRF session auth without CSRF
```

**How to verify.** Read the effective cookie config (including env overrides and `trust proxy`), trace login to a regenerate or `login()` call, and trace logout to server-side destruction. **Common false positives:** APIs authenticated only by `Authorization` headers, which browsers do not attach cross-site; signed webhook receivers; Next.js Server Actions, which are POST-only and compare `Origin` with `Host` (but review any widened `serverActions.allowedOrigins`).

## Token handling

Rule: `PSC-AUTHN-008` (token in Web Storage; CWE-522, ASVS v5.0.0-3.3.4). Everything else here is **Semantic review**.

**What to look for.**
- **Storage:** any XSS payload can read `localStorage`/`sessionStorage` tokens. Prefer `HttpOnly; Secure; SameSite` cookies with CSRF defense, or a backend-for-frontend that keeps tokens server-side; SPAs may hold access tokens in memory only.
- **Refresh tokens** ([RFC 9700 §2.2.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.2.2)): for public clients they must be sender-constrained ([DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html); [mTLS, RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html)) or rotated. With rotation, store the token family and revoke it when a consumed token is reused. Flag refresh endpoints that return the same refresh token, never expire it, or do not bind it to the client and user.
- **Access tokens:** short-lived and audience-restricted (RFC 9700 §2.3), with one audience per downstream API rather than a universal token.
- **Leakage (CWE-532, CWE-598):** tokens in query strings (`?access_token=`, discouraged by RFC 6750 §2.3) leak into logs, history, and `Referer`. Check request loggers, error trackers, and APM for `Authorization`/`Cookie` capture (ASVS v5.0.0-16.2.5); pino `redact` and Sentry scrubbing fix it. Unavoidable URL tokens such as magic links must be single-use and short-lived, served with `Referrer-Policy: no-referrer`, and exchanged immediately for a session.
- **Replay (CWE-294):** one-time tokens (reset, magic link, OTP, OAuth code, DPoP proof `jti`) are consumed atomically.
```ts
localStorage.setItem('access_token', data.access_token);   // vulnerable
res.cookie('__Host-at', accessToken, { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 900_000 }); // fixed
```
```py
# fixed (Django): atomic single-use consume; a concurrent replay updates zero rows
n = ResetToken.objects.filter(digest=digest(tok), used_at__isnull=True,
                              expires_at__gt=now()).update(used_at=now())
if n != 1: raise PermissionDenied
```

**How to verify.** Grep the frontend for storage writes of `token|jwt|access|refresh`, and trace the refresh endpoint's persistence. **Common false positives:** non-secret values in Web Storage (UI preferences, publishable keys); native apps using OS keychains; short-lived, audience-bound tokens (downgrade severity, don't dismiss).

## Token overload, lifetime, and offboarding (PSC-TOKEN-001…009)

A self-contained token is a cached authorization decision. Everything in it (roles, groups, scopes, tenant, profile) stays true until it expires, whatever happens in the database. The `PSC-TOKEN-*` rules find where that cache is too big, lives too long, cannot be invalidated, or survives offboarding. Low-severity results are **design notices**: reported and shown in the `tokens` posture row, but never counted as compliance gaps or CI failures on their own.

| Rule | Signal | Default severity |
|---|---|---|
| TOKEN-001 | Roles, permissions, groups, scopes, or memberships signed into an issued token | low; medium when several authorization claims ride in a token that lives over 24 hours or never expires |
| TOKEN-002 | Access or ID token lifetime over 1 hour, or stateless session over 24 hours | low; medium over 24 hours (sessions over 7 days) or never expiring, unless the value is a framework default |
| TOKEN-003 | Refresh tokens not rotated and invalidated on use (custom endpoints, SimpleJWT without `ROTATE_REFRESH_TOKENS` + `BLACKLIST_AFTER_ROTATION` + `token_blacklist`) | medium; low for SimpleJWT with a refresh lifetime of 1 day or less |
| TOKEN-004 | Refresh mints new tokens without loading the account (high confidence when it copies the old token's claims) | medium |
| TOKEN-005 | Self-contained tokens with no server-side revocation, or logout that only clears the cookie | low; medium when tokens live over 24 hours |
| TOKEN-006 | Deactivating, deleting, or removing a member does not end sessions or tokens, and requests do not re-check the account | medium |
| TOKEN-007 | A whole user record or a profile with personal data signed into a token | medium |
| TOKEN-008 | `groups` claim read with no handling of Microsoft Entra's group overage | medium |
| TOKEN-009 | Broad provider scopes (`https://mail.google.com/`, GitHub `repo`, Graph `*.ReadWrite.All`) | low; medium when agent or MCP tools use the grant |

**Why the thresholds.** NIST SP 800-63B-4 §2.2.3 requires a definite overall reauthentication timeout that SHOULD be no more than 24 hours at AAL2, and an inactivity timeout that SHOULD be no more than 1 hour; its session-cookie guidance says cookies SHALL NOT contain cleartext personal information. ASVS v5.0.0-7.3.2 asks for an absolute session lifetime; RFC 9700 §2.2.2 and §4.14.2 require rotation or sender-constraining of refresh tokens for public clients. ASVS v5.0.0-8.3.2 says authorization changes must apply immediately, or be mitigated, when decisions rely on self-contained token data.

**Size limits are real limits.** Browsers must support at least 4,096 bytes per cookie (RFC 6265 §6.1); nginx rejects any header line over 8 KB by default (`large_client_header_buffers 4 8k`) and Node.js rejects requests whose headers total over 16 KB (`431`). Microsoft Entra omits the `groups` claim entirely above 200 groups in a JWT (150 in SAML, 6 with the implicit flow) and sends `_claim_names.groups` or `hasgroups` instead; code that reads `groups` without checking for overage treats a member of many groups as a member of none, or worse, falls back to a default role.

**Unit traps.** `jsonwebtoken` reads a numeric `expiresIn` as seconds and a bare numeric string as milliseconds (`'3600'` is 3.6 seconds); `jose` accepts `'2h'`; PyJWT `exp` is a `datetime` or Unix seconds. The scanner applies each library's units before comparing.

```ts
// overloaded: every permission and org role is frozen into the token for 7 days
jwt.sign({ sub: user.id, roles, permissions, orgs }, key, { expiresIn: '7d' });
// lean: identity and a version; permissions are looked up per request (or cached with invalidation)
jwt.sign({ sub: user.id, ver: user.tokenVersion }, key, { expiresIn: '15m' });
```

**Offboarding.** For TOKEN-006, deactivation must do at least one of: delete the user's sessions and refresh tokens, bump a `tokenVersion` that verification compares, or have every request load the account and reject inactive ones (SimpleJWT and Django sessions do this by default; `CHECK_USER_IS_ACTIVE` is on). Removing someone from an organization is offboarding too when the membership or role is in the token.

**Common false positives.** Tokens issued and rotated by an external identity provider (Auth0, Entra, Cognito) where the app only verifies; machine-to-machine tokens with a documented rotation process; lifetimes in test or seed code (reported with a `non-production-path` screening signal). Downgrade rather than dismiss when a short refresh window makes the exposure small.

**How to verify.** Decode a token from a running environment and measure it (`base64 -d` the payload; count claims and bytes). Deactivate a test user, then replay their access and refresh tokens. Revoke a role, then replay. Each replay that still works is the finding.

## OAuth and OIDC flows

Rule: `PSC-AUTHN-013` (implicit or password grant, missing PKCE/state; CWE-352). Standards: [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) and ASVS V10.

| Requirement | RFC 9700 | ASVS | Coverage |
|---|---|---|---|
| Authorization code + PKCE `S256`; `plain` rejected | §2.1.1 | v5.0.0-10.4.6 | `PSC-AUTHN-013` |
| No implicit grant (`response_type=token`) | §2.1.2 | v5.0.0-10.4.4 | `PSC-AUTHN-013` |
| No password grant (`grant_type=password`): MUST NOT | §2.4 | v5.0.0-10.4.4 | `PSC-AUTHN-013` |
| CSRF via PKCE, one-time `state`, or `nonce`; values unguessable | §4.7 | v5.0.0-10.2.1, v5.0.0-10.1.2 | `PSC-AUTHN-013` |
| Exact redirect URI match (no prefix, regex, or wildcard) | §2.1, §4.1.3 | v5.0.0-10.4.1 | **Semantic review** |
| Mix-up defense: validate `iss` in the response ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html)) | §4.4 | — | **Semantic review** |
| No open redirectors | §4.11 | — | **Semantic review** |
| Resource server rejects tokens for other audiences | §2.3, §4.10.2 | v5.0.0-10.3.1 | `PSC-AUTHN-003` |
```ts
// vulnerable: implicit flow, no state, no PKCE
res.redirect(`${AUTHZ_URL}?response_type=token&client_id=${CLIENT_ID}&redirect_uri=${CB}`);
// fixed
const verifier = randomBytes(32).toString('base64url');
const state = randomBytes(16).toString('base64url'), nonce = randomBytes(16).toString('base64url');
req.session.oauth = { verifier, state, nonce };
const code_challenge = createHash('sha256').update(verifier).digest('base64url');
res.redirect(`${AUTHZ_URL}?${new URLSearchParams({ response_type: 'code', client_id: CLIENT_ID,
  redirect_uri: CB, state, nonce, code_challenge, code_challenge_method: 'S256' })}`);
```
On the callback, compare `state` with the session value and delete it, exchange the code with the verifier, and validate the ID token's `iss`, `aud` (the client ID), `exp`, and `nonce`. Prefer a maintained client library (`openid-client`, Authlib) over a hand-rolled flow. **If the repository is an authorization server (Semantic review):** compare redirect URIs as exact strings, keep codes single-use and short-lived, enforce PKCE for public clients, rotate refresh tokens with reuse detection, and CSRF-protect consent screens.
```py
if redirect_uri.startswith(client.redirect_uri): ...                  # vulnerable: matches https://app.example.com.evil.net
if redirect_uri not in client.redirect_uris: raise InvalidRedirect()  # fixed: exact match
```
**Open redirects ([CWE-601](https://cwe.mitre.org/data/definitions/601.html)).** Check post-login `next`, `returnTo`, and `redirect` parameters, and flag a bare `res.redirect(req.query.next)`. In Django, gate them with `url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}, require_https=True)`.
```ts
if (typeof next !== 'string' || !/^\/(?![\/\\])/.test(next)) next = '/';   // fixed: same-origin path; rejects //evil, /\evil
```

**How to verify.** Trace authorize → callback → token exchange → session creation, and confirm each value is generated, stored, compared, and consumed once. **Common false positives:** `state` and PKCE handled inside a visibly configured library (Auth.js, `openid-client`); a confidential server-side client without PKCE (RECOMMENDED, not MUST, so report it as hardening).

## Credentials and secrets

Rules: `PSC-AUTHN-004` (hardcoded or fallback secret; [CWE-798](https://cwe.mitre.org/data/definitions/798.html), ASVS V13), `PSC-AUTHN-005` (credential committed to source). PCI DSS v4.0.1 8.6.2 prohibits hardcoded passwords for system and application accounts.

**What to look for.** Fallback defaults are the most common real bug, because they pass every test and then ship.
```ts
const secret = process.env.JWT_SECRET || 'dev-secret';       // vulnerable: prod silently signs with 'dev-secret'
const secret = requireEnv('JWT_SECRET');                      // fixed: throw at startup when unset
```
```py
SECRET_KEY = os.getenv("SECRET_KEY", "django-insecure-dev")  # vulnerable
SECRET_KEY = os.environ["SECRET_KEY"]                         # fixed: KeyError at boot
```
- Literal secrets in `jwt.sign/verify`, `session({ secret })`, `NextAuth({ secret })`, `app.secret_key`, or `SECRET_KEY`; private keys, live API keys, or a committed `.env`; secrets in Dockerfiles, compose files, or Helm values.
- Server secrets in browser-exposed variables (`NEXT_PUBLIC_*` and `VITE_*` are bundled into client code); HMAC keys shorter than the hash output (RFC 7518 §3.2 requires ≥256-bit keys for HS256).
- **Semantic review:** CI (`pull_request_target` workflows that check out PR code with secrets in scope, secrets echoed to logs, long-lived cloud keys where OIDC federation is available); rotation (can signing keys rotate without downtime via multiple active `kid`s? are keys shared across environments?).

**How to verify.** Check whether the literal is reachable from production config (environment selection, Docker entrypoint). A committed secret stays compromised after deletion, so require rotation and check git history, not just HEAD. Redact values in every report. **Common false positives:** `.env.example` placeholders, test fixtures, publishable client identifiers (Stripe `pk_`, Firebase web API keys), and deliberately public material (JWKS, PEM public keys).

## Password storage and policy

Rule: `PSC-AUTHN-009` (CWE-916, ASVS v5.0.0-11.4.2). The [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) sets these minimums: Argon2id with m=19 MiB, t=2, p=1; scrypt with N=2^17, r=8, p=1; bcrypt with cost ≥10 (legacy, inputs truncated at 72 bytes); PBKDF2-HMAC-SHA256 with 600,000 iterations.

**What to look for.** Plaintext equality (`user.password === req.body.password`); fast hashes (`md5`, `sha1`, `createHash('sha256').update(pw)`, `hashlib.sha256(pw.encode())`); low work factors (`bcrypt.hash(pw, 8)`, `gensalt(rounds=4)`, `pbkdf2Sync(pw, salt, 10000, …)`); Django `PASSWORD_HASHERS` led by MD5, SHA1, or unsalted hashers; reversible encryption; bcrypt pre-hashing that can emit NUL bytes.
```ts
const hash = createHash('sha256').update(password).digest('hex');     // vulnerable
const hash = await argon2.hash(password, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 }); // fixed
```
```py
ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)    # fixed (argon2-cffi)
ph.verify(stored, password)
if ph.check_needs_rehash(stored): user.password = ph.hash(password)   # upgrade on login
```
**Policy (Semantic review).** [NIST SP 800-63B-4](https://csrc.nist.gov/pubs/sp/800/63/b/4/final) requires at least 15 characters for single-factor passwords (8 when used only within MFA), acceptance of at least 64, no composition rules, no forced periodic rotation, and a blocklist check. ASVS: v5.0.0-6.2.1 (minimum 8, 15 recommended), v5.0.0-6.2.4 (top-3000 list), v5.0.0-6.2.5 (no composition rules), v5.0.0-6.2.10 (no forced rotation), v5.0.0-6.2.12 (breached-password check). PCI DSS 8.3.6 requires ≥12 characters for in-scope systems. Flag `maxLength: 16`, silent truncation, composition regexes, password-expiry jobs, and a missing blocklist.

**How to verify.** Find the hash-on-register path *and* every other password-set path (reset, admin create, import). **Common false positives:** SHA-256 of high-entropy API keys or tokens used for lookup (they are not passwords); legacy hashing inside a migration that rehashes.

## Brute force, enumeration, timing

Rules: `PSC-AUTHN-017` (no brute-force protection; CWE-307, ASVS v5.0.0-6.3.1), `PSC-AUTHN-015` (timing-unsafe secret comparison; CWE-208).

**What to look for.**
- **Rate limiting:** login, reset, OTP/MFA verification (six-digit codes fall quickly without limits), magic-link and SMS sending, API-key and token endpoints. Key limits by account *and* source, not IP alone, because credential stuffing rotates IPs. NIST SP 800-63B-4 allows at most 100 consecutive failures per account. Prefer progressive delays or challenges over hard lockout, which is a DoS lever. Recognized libraries: `express-rate-limit`, `rate-limiter-flexible`, `@fastify/rate-limit`, `@nestjs/throttler`, `slowapi`, `fastapi-limiter`, `django-ratelimit`, `flask-limiter`, DRF throttles.
- **Enumeration (Semantic review, ASVS v5.0.0-6.3.8, CWE-204):** login, registration, and reset return identical bodies, status codes, and timing for unknown users and wrong passwords.
```py
if not (user := User.objects.filter(email=email).first()): return deny()  # vulnerable: unknown users skip hashing
user = User.objects.filter(email=email).first()                           # fixed: equal work either way
ok = check_password(password, user.password if user else DUMMY_HASH)
if not (user and ok): return deny()
```
- **Constant-time comparison (`PSC-AUTHN-015`):** compare secrets with `crypto.timingSafeEqual` or `hmac.compare_digest`.
```ts
if (req.headers['x-api-key'] === API_KEY) return next();                // vulnerable
const a = Buffer.from(String(req.headers['x-api-key'] ?? '')), b = Buffer.from(API_KEY);
if (a.length === b.length && timingSafeEqual(a, b)) return next();      // fixed (throws on unequal lengths)
```

**How to verify.** Confirm the limiter is attached to the auth routes (not just installed), keyed sensibly, and backed by a shared store when there are multiple instances. **Common false positives:** limits at a WAF, gateway, or hosted IdP login (confirm from config, otherwise report "Not verifiable from repository"); comparisons of non-secret values; lookups by a hash of the presented key.

## Service and machine authentication

Rule: `PSC-AUTHN-014` (TLS certificate verification disabled; [CWE-295](https://cwe.mitre.org/data/definitions/295.html)). Everything else here is **Semantic review**.

**What to look for.** `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED='0'`, `verify=False` (requests, httpx), `ssl._create_unverified_context()`, `CERT_NONE`, `check_hostname = False`.
```py
requests.post(url, json=body, verify=False)                       # vulnerable
requests.post(url, json=body, verify="/etc/ssl/internal-ca.pem")  # fixed: pin the internal CA
```
- **API keys:** ≥128-bit random with an identifiable prefix; stored hashed; scoped, bound to an owner and tenant, expiring, and revocable; accepted only from a header, never a query string. **Service tokens:** short-lived and audience-restricted per downstream service. One shared `INTERNAL_API_KEY` that every service accepts turns one compromised service into all of them.
- **mTLS ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html)) and workload identity ([SPIFFE](https://spiffe.io/docs/latest/spiffe-about/overview/) SVIDs):** the receiver authorizes the *peer identity* (SPIFFE ID or certificate SAN), not merely "a valid certificate from our CA".
- **Standing privileges:** service accounts or DB roles with admin or RLS-bypass rights doing routine, user-initiated work, whereas decisions must use the originating subject's permissions (ASVS v5.0.0-8.3.3). Watch for "the internal network is trusted" assumptions, such as `/internal/*` routes without auth that are reachable through the public ingress.

**How to verify.** Map each service credential to its holder, audience, lifetime, and privileges, and check deployment manifests for exposure. **Common false positives:** `verify=False` in local-only scripts or tests (confirm no deployed code path uses them).

## Identity tracing and propagation

Rule: `PSC-AUTHN-010` (identity or tenant trusted from a client-controllable header; [CWE-290](https://cwe.mitre.org/data/definitions/290.html), ASVS v5.0.0-8.3.1). The tracing itself is **Semantic review**.
```text
User → API Gateway: JWT validated → Service A: user context propagated → Service B: trusts identity header
```
If Service B trusts a header that an untrusted caller can set, there is an identity-propagation vulnerability even when the gateway validates JWTs correctly.

**Method.**
1. Find where the principal is created (`req.user`, `request.state.user`, `Depends(get_current_user)`, GraphQL `context`, MCP `authInfo`).
2. For each outbound call, record which identity is sent: the user's token, a service token, a minted internal token, a header, or a message field.
3. For each receiver, record what it trusts and why that is safe. Is the signature verified? Is the audience this service? Can an untrusted caller reach it directly?
4. For queues and workers, check who can publish, whether the payload identity is authenticated (signed, or carried as a verifiable token), and whether the worker re-authorizes as the originating subject (ASVS v5.0.0-8.3.3) instead of using its own privileges.
5. Record every "trusts identity from" edge in the access graph as observed or inferred.
```py
def current_user(x_user_id: str = Header()): return x_user_id   # vulnerable: anyone reaching the pod is anyone
def current_user(a: str = Header(alias="x-goog-iap-jwt-assertion")):  # fixed: verify the signed assertion
    return jwt.decode(a, iap_public_key(a), algorithms=["ES256"],
                      audience=IAP_AUDIENCE, issuer="https://cloud.google.com/iap")["sub"]
```

| Gateway | Header | Trust only if |
|---|---|---|
| AWS ALB (OIDC) | `x-amzn-oidc-data` | Signed ES256 JWT: verify it with the regional ALB public key for its `kid` and check that `signer` equals your ALB ARN. `x-amzn-oidc-identity` is unsigned. |
| Google IAP | `x-goog-iap-jwt-assertion` | Signature, `iss` = `https://cloud.google.com/iap`, and `aud` are verified; never `x-goog-authenticated-user-email` alone. |
| Azure App Service auth | `x-ms-client-principal` | Unsigned base64 JSON, so trust it only when every request must traverse App Service authentication (no other ingress, image not deployed elsewhere). |
| Kong | `x-consumer-id` | Upstream is reachable only via Kong. With an `anonymous` consumer configured, failed auth still forwards, so check `x-anonymous-consumer`. |
| oauth2-proxy | `x-forwarded-user`, `x-auth-request-user` | The proxy (or nginx `auth_request`) overwrites client values, skip-auth routes cannot carry them, and the app is not directly reachable. |

**How to verify.** Confirm these network guarantees, or lower your confidence: the edge strips inbound identity headers, including `_` variants (CGI-style environ maps `X_User_Id` and `X-User-Id` to the same key unless the server drops underscore headers); services are reachable only via the gateway (security groups, Kubernetes NetworkPolicy, private ingress); service-to-service traffic is mutually authenticated. Recommend that each service verify tokens carrying its own audience. Exchange tokens at trust boundaries ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html)) instead of forwarding a token minted for another audience. Inside a trust domain, propagate signed user and workload context with Transaction Tokens ([draft-ietf-oauth-transaction-tokens-11](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/), `Txn-Token` header; still a draft). **Common false positives:** header trust behind a gateway whose header stripping and exclusive ingress you can cite from config.

## Authentication bypass

Rules: `PSC-AUTHN-011` (sensitive or state-changing entrypoint without authentication; CWE-306, ASVS v5.0.0-8.2.1, OWASP API2), `PSC-AUTHZ-012` (authorization only in Next.js middleware/proxy). Everything else here is **Semantic review**.

**What to look for.**
- **Express registration order:** middleware covers only routes registered after it.
```ts
app.get('/api/export', exportAll);   // vulnerable: registered before auth, so it is public
app.use('/api', requireAuth);         // fixed: move this above every /api route
app.get('/api/users/:id', getUser);
```
- **Fastify encapsulation:** a hook added inside one plugin does not cover sibling plugins (and `fastify-plugin` deliberately breaks encapsulation).
```ts
app.register(async (priv) => { priv.addHook('onRequest', priv.authenticate); priv.register(adminRoutes); });
app.register(reportRoutes);   // vulnerable if it needs auth: sibling context, no hook
```
- **NestJS:** a global `APP_GUARD` with a narrow `@Public()` opt-out is the safe default. Flag `@Public()` on whole controllers, guards that `return true` when no token is present, and hybrid apps, where `useGlobalGuards()` does not cover WebSocket gateways or microservice handlers by default.
- **Next.js:** middleware (renamed `proxy` in Next 16) is for optimistic checks only ([auth guide](https://nextjs.org/docs/app/guides/authentication)). [CVE-2025-29927](https://github.com/advisories/GHSA-f82v-jwr5-mffw) bypassed middleware via `x-middleware-subrequest`; it is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3, and Vercel, Netlify, and Cloudflare deployments were unaffected while `next start` and standalone builds were affected. Server Actions are public POST endpoints that need their own session check ([data security](https://nextjs.org/docs/app/guides/data-security)), and layout checks do not re-run on client navigation.
```ts
export async function deleteProject(id: string) { await db.project.delete({ where: { id } }); } // vulnerable: page guard doesn't apply
export async function deleteProject(id: string) {        // fixed: verify inside the action (DAL)
  const session = await verifySession();
  await db.project.deleteMany({ where: { id, orgId: session.orgId } });
}
```
- **Alternate paths:** debug, test, and impersonation routes; `NODE_ENV !== 'production'` guards (they fail open when the variable is unset) and Django `DEBUG = True`; GraphQL or WebSocket servers attached before auth (Socket.IO `io.use()`, ws upgrade handlers, `graphql-ws` `onConnect`), where cookie-authenticated upgrades must check `Origin` (CWE-346); legacy `/v1` and mobile APIs; static routes that serve uploads.
- **Method override:** `method-override` (`X-HTTP-Method-Override`, `_method`) turns a gateway-allowed POST into a DELETE. Express also answers HEAD requests with GET handlers.
- **Path normalization:** gateway or WAF path rules must agree with the app router. Express routing ignores case and trailing slashes by default, so `/Admin/` reaches `/admin`. Also try `%2f`, `%2e`, `//`, `;` parameters, and double encoding.

**How to verify.** Compare the scanner's entrypoints where `authn` is `none` or `unknown` against the [identity inventory](#identity-inventory), and rule out gateway and global layers for each one. Confidence is high when sibling routes are enforced and this one is not. Put the gateway path rules side by side with the router settings, and mark normalization issues `needs-runtime`. **Common false positives:** intentionally public routes (login, health, public catalog, signed webhook receivers); confirm the intent from naming, docs, or the `public_paths` config.

## CORS with credentials

Rule: `PSC-AUTHN-019` ([CWE-942](https://cwe.mitre.org/data/definitions/942.html), ASVS V3.5, OWASP API8).

**What to look for.**
```ts
app.use(cors({ origin: true, credentials: true }));                        // vulnerable: reflects any Origin
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));  // fixed: exact allowlist
```
```py
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)  # vulnerable: Starlette reflects Origin
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)  # fixed
```
Django: `CORS_ALLOW_ALL_ORIGINS = True` together with `CORS_ALLOW_CREDENTIALS = True`. **Semantic review:** unanchored regexes (`/example\.com/` matches `example.com.evil.net`), suffix checks (`endsWith('example.com')` matches `evilexample.com`), an allowed `null` origin (sandboxed iframes send it), and origin callbacks that return `true` on error.

**How to verify.** Find the effective CORS config per router, and determine whether auth uses ambient credentials (cookies). **Common false positives:** `'*'` with credentials (browsers refuse it; low); reflection on APIs authenticated only by `Authorization` headers (no ambient credentials; downgrade).

## Webhooks

Rule: `PSC-AUTHN-012` (CWE-347). Verify the signature over the **raw** request bytes, enforce a timestamp tolerance, and dedupe event IDs to stop replay.

**What to look for.** A global `express.json()` registered before the webhook route (verification then fails on re-serialized JSON, so developers disable it); verification only when the header is present; non-constant-time comparison; no event-ID dedupe.
```ts
app.post('/webhooks/stripe', express.json(), (req, res) => handle(req.body));   // vulnerable: unsigned JSON
app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {   // fixed
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'] as string, WH_SECRET);
  if (await alreadyProcessed(event.id)) return res.sendStatus(200);
});
```
```py
body = await request.body()                       # fixed (FastAPI): raw bytes, not request.json()
ts = int(request.headers["x-signature-timestamp"])
if abs(time.time() - ts) > 300: raise HTTPException(401)
mac = hmac.new(SECRET, f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
if not hmac.compare_digest(mac, request.headers["x-signature"]): raise HTTPException(401)
```

**How to verify.** Trace the body-parser chain for the webhook path, and confirm that the secret comes from config and that a failure returns 4xx before any side effect. **Common false positives:** receivers that ignore the payload and re-fetch the event by ID from the provider's API; mTLS-authenticated senders.

## Agent and workload identity

**Semantic review.** Human, agent, and workload principals, along with the delegator and task context, must be distinguishable from the moment of authentication. An agent that reuses a human session or a shared service credential cannot be audited, constrained, or revoked separately (`PSC-AGENT-002`). MCP servers need authentication, audience-validated tokens, and no token passthrough (`PSC-MCP-001`, `PSC-MCP-002`, `PSC-MCP-003`). See [agentic-security.md](agentic-security.md) for agent registration, delegation (RFC 8693 `act`/`may_act`), and revocation, and [mcp-security.md](mcp-security.md) for MCP transports.

## Authentication review checklist

- [ ] Every identity path is inventoried, and alternative paths enforce the same MFA, rate limits, and session handling as the primary login.
- [ ] JWT signatures are verified before use, with an algorithm allowlist, no `none`, and keys from pinned issuer config (`PSC-AUTHN-001`, `PSC-AUTHN-002`).
- [ ] `exp` is issued and required, `aud` and `iss` are checked, and `typ` separates token kinds (`PSC-AUTHN-003`, `PSC-AUTHN-016`).
- [ ] No jsonwebtoken <9.0.0 or python-jose for verification, and no Next.js release affected by CVE-2025-29927 where middleware is relied on (`PSC-AUTHN-020`).
- [ ] Session cookies are `Secure`, `HttpOnly`, `SameSite`, and `__Host-` where possible, with a production store (`PSC-AUTHN-006`).
- [ ] The session ID is regenerated at login and on privilege change (`PSC-AUTHN-018`).
- [ ] Idle and absolute timeouts exist, sensitive changes require re-authentication, and logout, password reset, and account disable invalidate sessions and refresh tokens (with a JWT revocation strategy).
- [ ] Every cookie-authenticated state change has CSRF defense, with no stray `csrf_exempt` or disabled `enforce_csrf` (`PSC-AUTHN-007`).
- [ ] No tokens appear in Web Storage, URLs, or logs (`PSC-AUTHN-008`), and refresh tokens are rotated with reuse detection or sender-constrained (`PSC-TOKEN-003`, `PSC-TOKEN-004`).
- [ ] Tokens carry identity, not the permission model or a user profile (`PSC-TOKEN-001`, `PSC-TOKEN-007`); lifetimes are short (`PSC-TOKEN-002`); group claims handle Entra overage (`PSC-TOKEN-008`); provider scopes are minimal (`PSC-TOKEN-009`).
- [ ] Logout, deactivation, and membership removal end sessions and tokens, or every request re-checks the account (`PSC-TOKEN-005`, `PSC-TOKEN-006`).
- [ ] OAuth uses the code flow with PKCE S256, `state`/`nonce`, and no implicit or password grant (`PSC-AUTHN-013`).
- [ ] Redirect URIs match exactly, `iss` is validated across multiple authorization servers, there are no open redirects, and OIDC accounts are keyed by (`iss`, `sub`).
- [ ] There are no hardcoded or fallback secrets, and the app fails fast when a secret is missing (`PSC-AUTHN-004`).
- [ ] No credentials are committed, and leaked ones were rotated (`PSC-AUTHN-005`); no server secrets in `NEXT_PUBLIC_*`/`VITE_*`.
- [ ] Passwords use Argon2id, scrypt, bcrypt, or PBKDF2 at OWASP parameters (`PSC-AUTHN-009`) under a NIST-aligned length and blocklist policy.
- [ ] Login, reset, OTP, and token endpoints are rate-limited (`PSC-AUTHN-017`), with no account enumeration.
- [ ] Secret comparisons are constant-time (`PSC-AUTHN-015`), and TLS verification is never disabled in deployed code (`PSC-AUTHN-014`).
- [ ] Service credentials are short-lived, audience-scoped, and least-privileged, with no shared internal key.
- [ ] Identity is traced end to end, and no service trusts a client-settable identity or tenant header (`PSC-AUTHN-010`); gateway headers are verified signed assertions or network-guaranteed.
- [ ] Workers and queue consumers re-authorize as the originating subject.
- [ ] No route is registered before its auth middleware, no sibling router or plugin is left unprotected (`PSC-AUTHN-011`), and gateway and app agree on path normalization and method handling.
- [ ] Next.js authorization lives in the data layer and in every Server Action, not only in middleware/proxy (`PSC-AUTHZ-012`).
- [ ] CORS with credentials uses an exact allowlist (`PSC-AUTHN-019`).
- [ ] Webhooks are verified over the raw body, with timestamp tolerance and replay dedupe (`PSC-AUTHN-012`).
- [ ] Human, agent, and workload identities are distinguishable.
