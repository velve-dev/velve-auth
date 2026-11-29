# Security

## Hashing and encryption

- Passwords are hashed with Argon2id, by default m=19456 KiB, t=2, p=1, which
  can only be raised. The PHC string is then encrypted with AES-256-GCM, so a
  database dump alone verifies no password.
- Tokens the server only compares are stored as SHA-256 hashes. Recovery codes
  are stored as HMAC-SHA256 under their own key.
- Values the server needs back are encrypted: TOTP secrets, PKCE verifiers and,
  only with `storeTokens`, provider tokens. Each ciphertext is bound to its
  owner, row and column, so a copy in another row does not open.
- Eight purpose keys come from one root key through HKDF-SHA256. A value made
  under one purpose cannot be checked or opened with another, and every stored
  value records its key version.
- Secrets are compared in constant time.

Losing the root key loses every password, TOTP secret and recovery code. Back it
up outside the database and keep every version stored rows still use.

## Sessions and cookies

- A session token is 32 random bytes from `crypto.getRandomValues`.
- The cookie is `__Host-velve_session` (or your `__Host-` name) with `HttpOnly`,
  `Secure`, `Path=/` and no `Domain`. No option turns these off. `SameSite` is
  `Lax` by default; `session.cookie.sameSite: "strict"` makes it `Strict`.
- Two more cookies exist: `__Host-velve_pending` between password and second
  factor (five minutes, same attributes), and `__Host-velve_oauth_state` during
  an OAuth flow (`Lax`, or `SameSite=None` for a provider that posts its answer).
- Two cookies of the same name in one request are refused.
- Every sign-in, second factor, password change and newly linked identity
  creates a new session row and deletes the old one in the same transaction.
- A password change or reset ends every other session of the account.
- Every request reads the session from the database, so revocation and disabling
  take effect at once.
- Every response carries `Cache-Control: no-store` and `Vary: Cookie`.

## Origins and redirects

- Every route except the two OAuth callbacks compares the `Origin` header with
  `origins` by exact equality. A server method takes `origin` for the same check.
- A reading route called without an `Origin` header passes when
  `Sec-Fetch-Site` is `same-origin`, a header no page can set.
- The only `GET` route that changes state is the OAuth callback
  `GET /sign-in/oauth/callback/:provider`. It consumes the flow and issues a
  session, and the one-time `state` protects it.
- A redirect target is a path on your own site. A full URL, `//host` or a scheme
  is refused.

## The actor principle

A repository method that reaches a user's rows needs an `Actor`, and an actor
can only come from a resolved session, a redeemed one-time token or a consumed
OAuth flow. The owner condition sits in the SQL predicate, so someone else's row
looks exactly like a missing one. The caller's identity never comes from the
request body.

## Rate limits and enumeration resistance

- Each route has a token bucket per client address (IPv6 per `/64`) and, where
  an account is named, per account. The account key is an HMAC of the normalised
  identifier, so known and unknown names count alike.
- `X-Forwarded-For` is read only behind `trustedProxies`.
- The password length (8 characters to 4096 bytes) is checked before any lookup.
  At most `min(4, hardware concurrency)` key derivations run at once, and
  `password.concurrentHashLimit` can lower that. A request that waits five
  seconds is refused with `rate_limited`.
- Sign-in runs the same queries and one Argon2id verification whether or not
  the account exists, using a dummy hash for an unknown name, and answers
  `invalid_credentials` for every kind of failure.
- Sign-up with a taken address answers like a new sign-up and emails the owner
  a sign-in link instead. Reset and change requests answer the same for unknown
  addresses.
- `src/core/http/error-map.ts` alone decides what a caller learns. The real
  reason goes to your `log`.

## The sealed security state

The threat is someone who can write to the `velve` schema but does not have the
root key. Unprotected, they could add their own password, passkey or address to
an account, or revive a revoked session.

- Each account has a seal: an HMAC under the `state-mac` key over its address,
  password, TOTP, passkeys, identities, recovery codes, disabled flag and
  session epoch.
- A legitimate change checks the seal, writes, recomputes the seal and raises
  its version in one transaction under the account lock.
- Sign-in, factor checks, session resolution and token redemption check the seal
  before using anything it covers.
- Every session, one-time token, pending authentication and WebAuthn challenge
  carries a MAC under `token-mac` binding its hash to owner and purpose.
- A broken seal answers like an ordinary failure and calls
  `securityState.alarm`. Only `maintenance.resealSecurityState` accepts it again.
- An account holds at most 20 passkeys and 10 identities by default.

An attacker who also holds the root key can forge everything. Without a plugin
anchor that keeps seal versions elsewhere, an account can be rolled back to an
older state that was valid at the time.

## What the library does not do

No account lockout (rate limits slow guessing instead), no minimum response
time and no audit log. [overview](overview.md) lists the rest.

## What your application must do

- Keep the root key secret and backed up, with the same key ring on every
  process.
- Serve over HTTPS, since the cookies are `Secure`.
- Set `origins` and `trustedProxies` to exactly what you run.
- Pass a `log` function and act on the security-state alarm.
- Decide who may call `auth.user.disable`, `enable` and `delete`.
- Deliver the emails and build the links in them.
- Call `maintenance.sweep()` on a schedule.
- Protect your pages against cross-site scripting. A script cannot read the
  session cookie, but it can still call the API.

## The ignored advisory

`package.json` sets `pnpm.auditConfig.ignoreGhsas` to `GHSA-vfj7-8cjw-p6xm`, a
high-severity stack exhaustion in `braces` through deeply nested patterns, in
versions up to 3.0.3. `braces` reaches this repository only as a development
dependency (`knip`, `fast-glob`, `micromatch`), and `pnpm audit --prod` finds
nothing. No fixed version exists to upgrade to, and the patterns it expands here
are globs the repository writes itself. `test/audit-exception.test.ts` fails if
`braces` becomes reachable from what ships or no installed version is inside the
advisory's range any more, so the exception ends with its reason. The setting
ships in the published `package.json` but does nothing for a consumer.
