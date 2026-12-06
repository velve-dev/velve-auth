# Security

In this chapter: how the library stores secrets, keeps sessions, reads input,
checks origins, limits requests and seals each account's ways in; what it
leaves to your application; and its known limitations.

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
- A password change or reset ends every other session of the account, and the
  first confirmation of an address ends every session of the account.
- Every change of the ways in made from a session ends every other session of
  the account and gives the caller a new one: enrolling or removing TOTP,
  registering or removing a passkey, generating recovery codes, and linking or
  unlinking a provider.
- The new session keeps the caller's sign-in time and absolute deadline, so no
  change restarts freshness; only a new sign-in does.
- On an account with TOTP, a passkey or recovery codes, such a change, a
  password change and the start of an enrolment need a session that proved one
  of them. A session that holds only the password answers
  `freshness_required`.
- A sign-up deletes the session row the browser presented, whoever owns it.
- Every response carries `Cache-Control: no-store`, `Vary: Cookie` and
  `X-Content-Type-Options: nosniff`.

## Request input

- A name that appears twice in the query, in a form or in one JSON object, at
  any depth, is refused with `invalid_input` rather than one value chosen.
- The handler stops reading a body past 64 KiB and answers 413
  `request_too_large`, and an OAuth provider answer past 256 KiB as
  `oauth_provider_error`. A NUL byte or a lone surrogate in any string answers
  `invalid_input`.
- A mail goes only to one normalised address. One that 2.x stored with list
  syntax such as `(` or `,` still signs in, but is never mailed: its link is
  spent and its notice skipped and logged.

## Origins and redirects

- Every route except the two OAuth callbacks compares the `Origin` header with
  `origins` by exact equality. A server method takes `origin` for the same check.
- A reading route called without an `Origin` header passes when
  `Sec-Fetch-Site` is `same-origin`, a header no page can set.
- The only `GET` route that changes state is the OAuth callback
  `GET /sign-in/oauth/callback/:provider`. It consumes the flow and issues a
  session, and the one-time `state` protects it.
- A redirect target is a path on your own site of at most 2048 characters. A
  full URL, `//host` or a scheme is refused.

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
- On a route anyone may call (sign-in, sign-up, reset and magic-link requests,
  recovery-code reset, passkey recovery), the account bucket is kept per account
  and client network (IPv4 `/24`, IPv6 `/48`), so a stranger who names an
  account spends their own tokens and not the owner's. Across all networks the
  account has a ceiling of twenty such buckets: 100 attempts, then one every 15
  seconds, by default.
- In mode `"username_email"` a password sign-in and a recovery-code reset take
  the address or the username. Each form gets a whole share of the account
  limit: `max(1, floor(capacity / 2))` tokens, never more than the configured
  capacity, and the refill scaled by the same factor. The default capacity of
  5 gives each form 2 tokens, 4 in all; a capacity of 1 gives each form 1
  token, 2 in all. The buckets are not keyed by the account the name resolves
  to, as that would tell whether an address and a username belong together.
- A refused request takes no token, from either bucket.
- Every route that mails an address the caller names (reset, magic link,
  passkey recovery, sign-up) shares one mail bucket per recipient and client
  network, of the account bucket's size, under a ceiling per recipient of four
  such buckets: 20 mails, then one every 75 seconds, by default. A request it
  refuses sends nothing and answers exactly like one it admits; sign-up then
  sends neither the confirmation nor the notice to an existing owner.
- With `rateLimit.proofOfWork` configured, a sign-in after repeated failures
  for the account or the address also asks for a solved proof of work.
- `toWebHandler` refuses to start without `connectionAddress`, and a server
  call to a route with an account bucket refuses without `ipAddress`
  (`ip_address_required`). A port is ignored. A request whose address does not
  read as an IP address shares one bucket per route with every other such
  request, and the first is logged.
- `X-Forwarded-For` is read only behind `trustedProxies`.
- The password length is checked before any lookup: a chosen password needs
  `password.minimumLength` characters (15 by default, never under 8), a
  presented one the floor of 8, and neither more than 4096 bytes.
  At most `min(4, hardware concurrency)` key derivations run at once, and
  `password.concurrentHashLimit` can lower that. A request that waits five
  seconds is refused with `rate_limited`.
- Sign-in runs the same queries and one Argon2id verification whether or not
  the account exists, using a dummy hash for an unknown name, and answers
  `invalid_credentials` for every kind of failure.
- Sign-up with a taken address answers like a new sign-up and emails the owner
  a notice without a link instead. Reset and change requests answer the same for unknown
  addresses.
- The real reason of a refusal goes only to your `log`. An unexpected error is
  logged by its class, its own code and the `at` lines of its stack, never by
  its message, which can quote what the caller sent.

## Unconfirmed addresses

Anyone can create an account at an address they do not own: with a password,
without one, or through a provider that does not vouch for the address. So in
modes `"email"` and `"username_email"`, until the address is confirmed:

- The account signs in and out as usual, but cannot enrol TOTP, generate
  recovery codes, register a passkey or link a provider. Each answers
  `address_not_confirmed`.
- An account a trusted provider creates with a verified address counts as
  confirmed from the start.

The first confirmation (confirmation link, magic link, address change, mailed
password reset or passkey recovery) removes, in the transaction that confirms:

- every passkey, TOTP secret, recovery code and waiting passkey recovery;
- every linked identity, unless a trusted provider verified that same address;
- the password, unless it was set in the session the link is redeemed in;
- every mailed link and pending sign-in from before;
- every session. The magic link and the reset sign the browser in, and a
  confirmation or address-change link redeemed in a session of the account
  replaces that session with a fresh one.

Each adding request checks under the account lock that the address is confirmed
and its session still exists, and an address-change or confirmation link asked
for in a session is kept only while that session still exists. A reset with a
recovery code proves only the code and confirms nothing; an unconfirmed account
cannot hold codes.

A reset with a recovery code stands in for one second factor. On an account that
also has TOTP or a passkey, it spends the code, writes nothing else and answers
`second_factor_required`; only TOTP or a passkey completes it, never a second
code. Where the codes are the only second factor, the reset goes through at once,
and its session holds only the password: it checked only the code, so it cannot
change the ways in.
A passkey challenge started as a second factor belongs to the pending sign-in
that started it. A second pending sign-in of the same account can neither finish
it nor spend it (E-3994).
At a passkey sign-in, a due passkey recovery takes over the account only after
the passkey's assertion verified. A cancel sent after the waiting period is too
late and activates the recovery without an assertion (S-INTEG-12); it gives the
account to no one who lacks the held passkey.

## The sealed security state

The threat is someone who can write to the `velve` schema but does not have the
root key. Unprotected, they could add their own password, passkey or address to
an account, or revive a revoked session.

- Each account has a seal: an HMAC under `state-mac` over its address,
  password, TOTP, passkeys, identities, recovery codes, disabled flag and
  session epoch. Every change checks and recomputes it under the account lock,
  and every sign-in, factor check, session resolution and redemption checks it.
- Session, one-time token, pending and challenge rows carry a MAC under
  `token-mac` that binds their hash to owner and purpose, and a second-factor
  challenge's MAC also binds the pending sign-in it belongs to.
- A broken seal answers like an ordinary failure and calls
  `securityState.alarm`. Only `maintenance.resealSecurityState` accepts it again.
- An account holds at most 20 passkeys and 10 identities by default.

An attacker who also holds the root key can forge everything. Without a plugin
anchor that keeps seal versions elsewhere, an account can be rolled back to an
older state that was valid at the time.

## Plugin boundaries

A plugin is trusted code in your process. The statement check on its SQL
catches mistakes; it is not a wall against a hostile plugin. A hard read
boundary needs `pluginDatabase`, a login role of its own, and
`pluginDatabaseRole` bounds what plugin SQL can write. Within that the library
limits what a plugin reaches:

- `ownTables.query` runs one statement on the plugin's own tables and refuses
  what it cannot read as PostgreSQL does, and built-ins that run SQL text or
  read a relation named in text.
- A plugin route gets no session or pending token and cannot write a cookie,
  and its answer never becomes one. Its name and path must lie in its own
  namespace.
- Every hook gets a frozen copy of its event, and a plugin's context, its clock
  included, is frozen. A `before…` hook, or an `after…` hook inside the
  sign-up transaction, refuses by throwing and nothing is written. Any other
  `after…` hook comes after the write and cannot undo it: its throw is logged
  and the answer fails with `internal_error`
  ([usage](02-usage.md#writing-plugins) lists which).
- A plugin's `revokeSession` can end any account's session. Each call names its
  actor and is logged, and it is announced to `beforeSessionRevoke` unless it
  runs inside a revocation hook or names a session that is not a library row.
- An anchor whose answer throws while it is read counts as unavailable and
  raises `anchor_unavailable`.

## What it leaves out

No deliberate account lockout, no minimum response time and no audit log.
[overview](01-overview.md) lists the rest. The per-account ceiling can still act
as a lockout; see the first known limitation below.

## Known limitations

Three limitations remain after the 3.0.0 changes. You can narrow the rate-limit
blocking with a proof of work or a passkey, and the Microsoft tenant rule with
an `issuer`. The username and length limits are small and stay as they are.

### Blocking by rate limits

Each network has its own account bucket on `POST /sign-in/password`, so one
network cannot block the owner. Two ways remain. Someone in the owner's own
`/24` or `/48`, such as a shared office or carrier NAT, shares the owner's
bucket. And the account's ceiling across all networks can be emptied: by
default someone who controls twenty or more `/24`s or `/48`s and sends one
attempt every five minutes from each keeps it empty, and the owner's password
sign-ins then answer `rate_limited`, even with the correct password. A proof of
work, where configured, makes each of those attempts cost the sender. Other
routes count in buckets of their own, so a passkey or an OAuth provider, where
enabled, still signs the owner in.

The mails to one address are bounded the same way. A stranger in one network
spends only that network's mail bucket. From four or more networks they can
empty the address's ceiling, and while it stays empty no reset, magic link,
passkey recovery or sign-up mail reaches that address, the owner's own
requests included; the answers still read as sent. Flooding the inbox stays
bounded by the same ceiling. A proof of work, where configured, makes every one
of those mail requests cost the sender.

### Microsoft sign-in tenants

The built-in `microsoft` provider uses the multi-tenant `/common` endpoints and
key set of `login.microsoftonline.com`. Its ID token must carry a `tid` claim,
and its `iss` must be `https://login.microsoftonline.com/{tid}/v2.0` for that
`tid` (E-3899); the signature, the audience and the nonce are checked as well.
Any tenant passes, personal accounts included. An `issuer` set on
`providers.microsoft` replaces the rule; set it to your tenant's issuer if only
that tenant may sign in.

No provider joins an existing account by email. A new provider identity whose
address an account already has answers `identity_link_required`, and the owner
links it from a signed-in session (S-LINK-2).

### Username and length limits

- `client.username.change` in a signed-in session can still tell whether a name
  is taken. Its route limit bounds this to a few probes per account; the
  availability check and sign-up share their own limit (E-3991).
- A password of 8 to 14 characters chosen before 3.0.0 keeps signing in: the
  minimum of 15 applies only when a password is chosen, so it stays until its
  owner changes it.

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

`package.json` ignores advisory `GHSA-vfj7-8cjw-p6xm`, a stack exhaustion in
`braces` up to 3.0.3. `braces` is only a development dependency, no fixed
version exists, and the patterns it expands here are the repository's own globs.
`test/audit-exception.test.ts` fails once `braces` reaches what ships or leaves
the advisory's range. The setting does nothing for a consumer.

Next: [Lessons learned](05-lessons-learned.md)
