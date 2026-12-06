# Security requirements

What must hold, whatever the code looks like. Each `S-` line is one requirement; the
prefix after `S-` names its area. Tests cite these ids, and
[the decisions index](README.md) explains how to read them.

## Equal timing (TIM)

- **S-TIM-1** — Every password endpoint runs the same database and KDF calls in the same order for existing and unknown identifiers.
- **S-TIM-2** — For an unknown identifier the core verifies a dummy PHC string with the default parameters through the same verifier.
- **S-TIM-3** — The KDF result is compared in constant time over buffers of equal length.
- **S-TIM-4** — A session is resolved by looking up `sha256(token)` only.
- **S-TIM-5** — The rehash after a sign-in runs in the background after the response is sent.
- **S-TIM-6** — Every endpoint that must not reveal whether an account exists does the same work either way and calls `send` exactly once.
- **S-TIM-7** — An unconfirmed address does not change the sign-in; it shows only to the account itself, as `User.emailVerifiedAt` and `address_not_confirmed`.

## Session fixation (FIX)

- **S-FIX-1** — Every sign-in, second-factor completion, password change and new linked identity inserts a new session row with a new token and deletes the previous row in the same transaction.
- **S-FIX-2** — No statement updates `velve.session.user_id`.
- **S-FIX-3** — After an S-FIX-1 event the previous token gets the same answer as no cookie, and its row is gone.
- **S-FIX-4** — The state between password and second factor is a row in `velve.pending_authentication` with its own token and cookie.
- **S-FIX-5** — The session cookie has the configured `__Host-` name, no `Domain` and `Path=/` in every response.
- **S-FIX-6** — Password reset and password change revoke all other sessions of the user.
- **S-FIX-7** — When an account has a second factor, redeeming a mailed reset token writes no password, revokes no session and creates no session; it spends the token and answers `second_factor_required` with the new password held back sealed in the pending row.
- **S-FIX-8** — Password, revocation of all sessions and new session of a held-back reset happen only when the second factor completes, in the transaction that removes the pending row and only while the seal under the account lock is unchanged.
- **S-FIX-9** — Every change of an account's ways in made from a session ends every session of the account under a new epoch and issues the caller's replacement in the same transaction.
- **S-FIX-10** — On an account with a second factor, a change of its ways in or its password needs a session that proved a second factor, and any other session gets `freshness_required`.
- **S-FIX-11** — A reset with a recovery code on an account that also has TOTP or a passkey spends the code and is held back as a mailed reset is, and only TOTP or a passkey completes it.

## Account enumeration (ENUM)

- **S-ENUM-1** — `POST /sign-in/password` with a wrong password answers an existing and an unknown identifier with the same status, headers (apart from `Date`) and body bytes.
- **S-ENUM-2** — `POST /sign-in/password` with a wrong password answers the same for a missing, unconfirmed, confirmed, disabled or password-less account.
- **S-ENUM-3** — `POST /sign-up` answers a taken and a free email with the same status, headers and body bytes, apart from fields the caller sent.
- **S-ENUM-4** — `POST /sign-up` with a taken email sends one message to the existing address, a notice without a link (E-619), instead of a confirmation link.
- **S-ENUM-5** — `POST /password/request-reset` and `POST /email/request-change` answer the same bytes for existing and unknown addresses.
- **S-ENUM-6** — The true reason of every refused sign-in is logged, and logged and delivered reasons split in exactly one place.
- **S-ENUM-7** — In mode `email` no endpoint answers whether an address exists.
- **S-ENUM-8** — `GET /username/available` returns only `available` and the rejection reason, has its own bucket of 10 per minute per address prefix and offers no prefix or similarity search.
- **S-ENUM-9** — While an account has turned recovery off, password reset and magic-link requests take the unknown-address branch for its address, and redeeming a link of the account answers as for an unknown token without spending it.
- **S-ENUM-10** — `POST /passkey-recovery/request` runs the same statements and answers alike for an unknown address, an account with recovery off and an account with recovery on, calling the send callback exactly once.

## Replay protection (REPLAY)

- **S-REPLAY-1** — Every single-use artefact is a row keyed by `sha256(token)` with a `purpose` and an `expires_at`.
- **S-REPLAY-2** — A one-time token is redeemed only by one `DELETE … WHERE token_sha256 = $1 AND purpose = $2 AND expires_at > now() RETURNING …`.
- **S-REPLAY-3** — An expired, a used and an unknown token get byte-identical answers.
- **S-REPLAY-4** — A TOTP code is accepted at most once per user and time step.
- **S-REPLAY-5** — A WebAuthn challenge lives at most 5 minutes, is consumed by `DELETE … RETURNING` and is accepted only for its purpose.
- **S-REPLAY-6** — An OAuth callback is accepted only if its `velve.oauth_flow` row still exists and has not expired.

## Secret randomness (RAND)

- **S-RAND-1** — Every secret random value comes from `crypto.getRandomValues`.
- **S-RAND-2** — A session token is 32 random bytes encoded as base64url without a modulo mapping.
- **S-RAND-3** — A recovery code carries 160 bits of entropy.
- **S-RAND-4** — One-time tokens, OAuth `state`, PKCE verifiers and WebAuthn challenges carry at least 256 bits of entropy.
- **S-RAND-5** — Secrets are generated in exactly one module.
- **S-RAND-6** — Database keys from `gen_random_uuid()` and secrets are separate types.

## One-time tokens (TOKEN)

- **S-TOKEN-1** — Every query on `velve.one_time_token` has `purpose` in its `WHERE` clause.
- **S-TOKEN-2** — A token redeemed for the wrong purpose gets the same answer as an invented one.
- **S-TOKEN-3** — A new one-time token deletes the user's earlier tokens of the same purpose in the same transaction.
- **S-TOKEN-4** — A one-time token acts only on the account in `one_time_token.user_id`.
- **S-TOKEN-5** — Deleting a user cascades to all fourteen user-bound tables.
- **S-TOKEN-6** — Every column in schema `velve` that references `velve.user(id)`, plugin tables included, has a foreign key with `ON DELETE CASCADE`.
- **S-TOKEN-7** — `oneTimeToken.resolve` names the account and purpose of a token only if its row passes every check a redemption makes, and answers every other token with the same `null`.

## Rate limits (RATE)

- **S-RATE-1** — The address rate key is the `/64` prefix for IPv6 and the full address for IPv4.
- **S-RATE-2** — Requests from different addresses of one `/64` share one bucket.
- **S-RATE-3** — `X-Forwarded-For` is read only when `trustedProxies` is configured.
- **S-RATE-4** — Without a client address, requests count against a shared bucket per route.
- **S-RATE-5** — The rate key uses the route name, not the raw path.
- **S-RATE-6** — A counter advances in one `INSERT … ON CONFLICT … DO UPDATE … RETURNING` statement.
- **S-RATE-7** — The account counter key is `HMAC(token-pepper, normalised identifier)`, not the account id.
- **S-RATE-8** — The per-route counter only raises the alarm and refuses no request.
- **S-RATE-9** — A proof-of-work challenge is stateless: random bytes, difficulty, expiry and an HMAC over the route name under a key derived from `cookie-sig`, and every unusable solution answers `proof_of_work_required` alike.
- **S-RATE-11** — With `rateLimit.proofOfWork`, the sign-up, reset-request, magic-link-request and recovery-request routes ask for a solved challenge on every call, and password and passkey sign-in ask once a failure counter reaches the threshold, before the account bucket, the KDF and the mail.
- **S-RATE-12** — On a route anyone may call, the account bucket is keyed on the account and the client network (IPv4 `/24`, IPv6 `/48`), so a stranger who names an account cannot spend its owner's tokens.

## Cookie attributes (COOKIE)

- **S-COOKIE-1** — The session cookie has the configured `__Host-` name and carries `HttpOnly`, `Secure`, `SameSite=Lax` by default and `Path=/`.
- **S-COOKIE-2** — No option turns off `HttpOnly` or `Secure` or adds a `Domain` to the session cookie.
- **S-COOKIE-3** — The pending cookie `__Host-velve_pending` lives 5 minutes and has the session cookie's attributes.
- **S-COOKIE-4** — The session cookie contains only the session token.
- **S-COOKIE-5** — A request with two cookies of the same name is refused.
- **S-COOKIE-6** — Every cookie the library sets is listed in the source.

## Cross-site requests (CSRF)

- **S-CSRF-1** — Every route except the two OAuth callback routes runs the origin check before its handler.
- **S-CSRF-2** — The origin check compares `new URL(header).origin` with an entry of `origins` by string equality.
- **S-CSRF-3** — An origin that differs only in scheme, port, prefix or suffix is refused with `origin_not_allowed`.
- **S-CSRF-4** — No `GET` route changes state, except the OAuth callback, which consumes its flow and issues a session.
- **S-CSRF-5** — The OAuth `state` is stored server-side in `velve.oauth_flow`.
- **S-CSRF-6** — A plugin cannot replace, bypass or run before the origin check.

## Row ownership (OWNER)

- **S-OWNER-1** — Every repository method on a table with a `user_id` column takes an `actor`.
- **S-OWNER-2** — The owner condition is in the SQL predicate, and an empty result is the refusal.
- **S-OWNER-3** — `POST /factor/webauthn/remove` deletes only the caller's own credential.
- **S-OWNER-4** — `POST /session/revoke` acts only on the caller's own sessions.
- **S-OWNER-5** — Unlinking acts only on the caller's own identities.
- **S-OWNER-6** — Every authorisation-relevant parameter is read from the request in one place.
- **S-OWNER-7** — The caller's identity comes only from the resolved session.
- **S-OWNER-8** — "Does not exist" and "belongs to someone else" get the same status, headers and body.
- **S-OWNER-9** — Ids of user-bound rows are `uuid` values from `gen_random_uuid()`.
- **S-OWNER-10** — A plugin writes core tables only through repository methods that take an actor, its context is frozen down to its parts, and its SQL is one statement read as PostgreSQL reads it or refused.
- **S-OWNER-11** — A plugin cannot override a core route, and its routes stay under its own name and path.
- **S-OWNER-12** — A plugin hook can refuse or observe, but not replace a response or the session resolution; it gets a frozen copy of its event, and a plugin route gets no token and no cookie writer.

## Identity linking (LINK)

- **S-LINK-1** — The only key between a provider identity and an account is `(provider, subject)`.
- **S-LINK-2** — A provider identity joins an existing account only through `identity.link.start` from a session of that account; a sign-in through a new identity whose address an account has writes nothing and answers `identity_link_required`.
- **S-LINK-3** — `velve.identity.subject` holds the provider's stable id, never an email address.
- **S-LINK-4** — The first confirmation of an address, by link, magic link, address change, mailed password reset or passkey recovery, deletes every passkey, TOTP secret, recovery code and waiting passkey recovery, every identity that did not prove the address, and a password set in another session, retires every mailed link and pending sign-in, and revokes every session of the account.
- **S-LINK-5** — If a provider reports no email, `velve.user.email` stays NULL in mode `username`.
- **S-LINK-6** — `provider_email_verified` is stored per identity and updated at every sign-in.
- **S-LINK-7** — Linking another identity issues a new session row with a new token.
- **S-LINK-9** — While a passkey recovery waits, every session of the account sees it and can cancel it, and its start is announced to the address and through `afterPasskeyRecoveryStart` with the `userId` only.
- **S-LINK-10** — In modes with an address, an account whose address is not confirmed enrols no TOTP, generates no recovery codes, registers no passkey and links no identity, and answers `address_not_confirmed`.

## No cached sessions (CACHE)

- **S-CACHE-1** — The core answers "who is signed in" with a database query on every request.
- **S-CACHE-2** — Session resolution is one query joined on `velve.user` that checks both deadlines and `disabled_at`.
- **S-CACHE-3** — Disabling an account takes effect on the next request of every session.
- **S-CACHE-4** — A pending state never becomes a session before the second factor is checked.
- **S-CACHE-5** — A plugin cannot cache or replace the session resolution.

## Redirect targets (REDIR)

- **S-REDIR-1** — The public interface takes a redirect target only as a path.
- **S-REDIR-2** — A redirect path that starts with `//` or `/\`, or has a scheme, userinfo or host, is refused.
- **S-REDIR-3** — The only `Location` the library sends is the OAuth callback's 302 to the stored `redirect_path`.
- **S-REDIR-4** — No `Location` or redirect query string contains a one-time token, session token or PKCE verifier.
- **S-REDIR-5** — Every origin check compares `new URL(x).origin` with `origins` by equality.
- **S-REDIR-6** — Provider endpoint URLs come only from the configuration at start.
- **S-REDIR-7** — Every response with a body is `application/json`.

## Data at rest (REST)

- **S-REST-1** — A `pg_dump` holds no token, challenge, recovery code, TOTP secret, PKCE verifier, provider token or password in cleartext, base64 or hex.
- **S-REST-2** — Values the server only compares are stored as SHA-256 `bytea`.
- **S-REST-3** — A recovery code is stored as `HMAC-SHA256` under `token-pepper`, with its key version.
- **S-REST-4** — Values the server needs in cleartext are stored AES-256-GCM encrypted.
- **S-REST-5** — A password is stored only as a canonical PHC string, AES-256-GCM encrypted under `password-enc`, with its key version.
- **S-REST-6** — Provider OAuth tokens are stored only if the application asks for it.
- **S-REST-7** — A generated PHC string matches the configured parameters exactly.

## Key handling (KEY)

- **S-KEY-1** — Working keys are derived by HKDF-SHA256 from a root key, one context per purpose.
- **S-KEY-2** — A value made under one purpose's key does not verify or decrypt under another's.
- **S-KEY-3** — Every protected value carries the key version it was written under.
- **S-KEY-4** — The `KeyProvider` gives one current version for writing and every ring version for reading.
- **S-KEY-5** — A root key rotation ends no session if every process has the new version and `maintenance.sealSecurityState` ran before the old one leaves.
- **S-KEY-6** — The library does not start without a root key of at least 32 bytes.
- **S-KEY-7** — An ID token signature is checked only with listed asymmetric algorithms against the provider's JWKS.

## Concurrent requests (RACE)

- **S-RACE-1** — Of 50 simultaneous redemptions of one one-time token, exactly one succeeds.
- **S-RACE-2** — Nothing reads a row before it is consumed.
- **S-RACE-3** — Of 50 simultaneous submissions of one TOTP code, exactly one succeeds.
- **S-RACE-4** — Of 50 simultaneous submissions of one recovery code, exactly one succeeds.
- **S-RACE-5** — Session re-issue and password change each run in one transaction.
- **S-RACE-6** — The rehash writes by compare-and-swap.
- **S-RACE-7** — The link and the recovery code of a passkey recovery are each spent by the one statement that removes their row, so concurrent starts have exactly one winner and an account never has more than one waiting recovery.

## Secure defaults (DEFAULT)

- **S-DEFAULT-1** — Every security setting defaults to the secure value.
- **S-DEFAULT-2** — No option turns off revoking other sessions on password change or reset.
- **S-DEFAULT-3** — No option turns off PKCE, the state check, the origin check or rate limiting.
- **S-DEFAULT-4** — Mode `username` without recovery codes is a start error.
- **S-DEFAULT-5** — A name conflict between plugins or with the core is a start error.
- **S-DEFAULT-6** — Argon2id defaults to `m = 19456` KiB, `t = 2`, `p = 1`, 32-byte output and 16-byte salt, and can only be raised.
- **S-DEFAULT-7** — The optional `hash-wasm` accelerator produces Argon2id values bit-identical to `@noble/hashes`.
- **S-DEFAULT-8** — With `webauthn.requireDiscoverableCredential` on, every passkey registration, in a session and at the end of a recovery, requests a discoverable credential with required user verification and accepts it only when the checked attestation carries `UV` and `credProps.rk` is `true`.

## Resource exhaustion (DOS)

- **S-DOS-1** — A password under 8 characters or over 4096 bytes is refused before any KDF call.
- **S-DOS-2** — The length check depends only on the input and runs before the user is resolved.
- **S-DOS-3** — A semaphore limits concurrent KDF calls to `min(4, cpus)`.
- **S-DOS-4** — A request that waits 5 seconds for the semaphore is refused with `rate_limited`.
- **S-DOS-5** — Rate limiting runs before the semaphore.
- **S-DOS-6** — The background rehash uses the same semaphore.

## Sealed state integrity (INTEG)

- **S-INTEG-1** — Every ciphertext is bound to its owner, row and column.
- **S-INTEG-2** — Every account has a seal: an HMAC under `state-mac` over its version, session epoch, address, disabled state and sign-in methods.
- **S-INTEG-3** — Every change to a sealed component checks the seal, writes, reseals and raises the version in one transaction under the account lock.
- **S-INTEG-4** — Sign-in, factor check, session resolution and token redemption check the seal before using what it covers.
- **S-INTEG-5** — A refusal for a broken state looks like the same path failing without one.
- **S-INTEG-6** — A plugin anchor learns every new seal and can set a minimum version.
- **S-INTEG-7** — Only `maintenance.resealSecurityState({ userId, reason })` with a non-empty reason reseals a broken state.
- **S-INTEG-8** — `maintenance.sealSecurityState()` seals existing accounts and re-encrypts their envelopes in the bound form.
- **S-INTEG-9** — Every session, one-time token, pending authentication and WebAuthn challenge row carries a `token-mac` HMAC, and a row that fails it counts as missing.
- **S-INTEG-10** — An account has at most `limits.passkeysPerAccount` passkeys (20) and `limits.identitiesPerAccount` identities (10).
- **S-INTEG-11** — The recovery switch is a component of the seal and changes only through `user.disableRecovery` and `user.enableRecovery` under the account lock, keeping the epoch and revoking no session.
- **S-INTEG-12** — A waiting passkey recovery and the `passkey_recovery` generation are components of the seal; start, cancel and activation are sealed changes under the account lock, and the held passkey signs nothing in before activation.
- **S-INTEG-13** — With `webauthn.attestation` an attestation counts as verified only when it is a full `packed` attestation with an AAGUID whose chain leads to a configured root without fetching a revocation list.
