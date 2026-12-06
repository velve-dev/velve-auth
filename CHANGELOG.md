# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [3.0.0] - 2026-12-07

This is the final release of `@velve/auth`. The repository will be archived on
2027-02-05 and gets no fixes after that date; see [SECURITY.md](./SECURITY.md)
and [Leaving Velve Auth](./docs/guide/06-leaving-velve-auth.md).

3.0.0 fixes vulnerabilities that every 2.x version has, so every installation
should upgrade. To upgrade: back up the database, stop every 2.x instance
(a 2.x instance that reads a 3.0 row can raise a spurious alarm), deploy 3.0.0
and run `auth.migrate()`, which applies migrations 5 to 10. No migration has a
downgrade. Then work through the breaking changes below.

### Removed

- The automatic link of a new OAuth identity to an existing account with the
  same address. Such a sign-in now answers `identity_link_required` (409) and
  writes nothing; the owner links the provider from a signed-in session with
  `identity.link.start`.
- The session, pending and OAuth state tokens and the cookie writer in the
  context of a plugin route. A plugin route handler now gets a
  `PluginRequestContext` without them, and its answer never sets a cookie.
- The `cause` field of the log line for an unhandled error. It is replaced by
  `errorClass`, `errorCode` and `stackFrames`; the error's message is never
  logged, as it can quote what the caller sent.

### Changed (breaking)

- **`connectionAddress` is required.** `toWebHandler` refuses to start without
  it (`connection_address_missing`). *Migration:* pass a function that returns
  the client's IP address, usually the socket's remote address.
- **Server calls need `ipAddress`.** A server call to a route with an account
  rate limit refuses without a readable `ipAddress` (`ip_address_required`).
  *Migration:* pass the client's IP address on every such call.
- **A chosen password needs 15 characters by default.**
  `password.minimumLength` defaults to 15, applies only where a password is
  chosen (sign-up, `password.set`, `password.change` and both resets), and can
  be lowered to the floor of 8; a value below 15 is reported as a weakening.
  Existing passwords keep signing in. *Migration:* set
  `password: { minimumLength: 8 }` to keep the old rule, for example where every
  account has a second factor.
- **Factor changes end every other session.** Enrolling or removing TOTP,
  registering or removing a passkey, generating recovery codes, and linking or
  unlinking a provider answer 200 with `session` and
  `revokedOtherSessionsCount` instead of 204, end every other session of the
  account and replace the caller's. The replacement keeps the caller's sign-in
  time and absolute deadline, so no change restarts freshness. *Migration:*
  read the new answer; over HTTP the new cookie is set for you, and a server
  call returns the new `sessionToken`.
- **A strong session for changes on a two-factor account.** On an account with
  TOTP, a passkey or recovery codes, a change of its ways in, a password change
  and the start of an enrolment from a session that proved only the password
  answer `freshness_required` (403). *Migration:* send the user through the
  second factor first.
- **Removing what the account does not hold.** Removing a passkey or identity
  the account does not have answers `factor_not_enrolled` (409).
  *Migration:* handle the code where you remove factors.
- **Resets on two-factor accounts are held back.** `password.redeemReset` and
  `password.redeemResetWithRecoveryCode` return a `RedeemResetResult`: either
  `status: "password_reset"`, or `status: "second_factor_required"` with a
  pending sign-in, on an account with TOTP or a passkey. Only that factor
  completes the reset and writes the password. A recovery-code reset that goes
  through at once signs in with a session that holds only `["password"]`.
  *Migration:* handle `second_factor_required` after a reset as after a
  sign-in.
- **Unconfirmed addresses.** Until an account's address is confirmed, enrolling
  TOTP, generating recovery codes, registering a passkey and linking a provider
  answer `address_not_confirmed` (409). The first confirmation of an address
  removes every passkey, TOTP secret, recovery code, waiting passkey recovery,
  identity that did not prove the address, password set in another session,
  mailed link and session of the account. A mailed reset on an unconfirmed
  account is its first confirmation. *Migration:* ask users to confirm their
  address before they add a factor.
- **Addresses are one normalised mailbox.** A new or mailed address may not
  hold `( ) < > [ ] : ; \ , " |` or start with `-`. A reset, magic-link or
  passkey-recovery request that names such text answers 400 `invalid_input`
  instead of 204. Accounts that 2.x stored with such an address still sign in
  and can change it, but nothing is mailed to them: a confirmation resend
  answers `address_not_mailable` (409), a notice is skipped and logged as
  `notice_not_sent`, and a passkey recovery does not start. An address-change
  link whose address the new rules refuse answers `invalid_token`.
  *Migration:* find those accounts with the SQL in
  [Usage](./docs/guide/02-usage.md#emails-and-links) and ask their owners to
  change the address.
- **Request limits.** A body over 64 KiB answers 413 `request_too_large`; an
  OAuth `redirectPath` over 2048 characters, a JSON body that names one field
  twice, any string with a NUL byte or a lone surrogate, a passkey label that is
  not 1 to 64 characters with a visible one, and a malformed WebAuthn response
  answer `invalid_input`. An OAuth provider answer over 256 KiB is
  `oauth_provider_error`. Every route declares `invalid_input`,
  `request_too_large` and `internal_error`. *Migration:* none for well-formed
  clients; the client types the WebAuthn responses as
  `RegistrationResponseJSON` and `AuthenticationResponseJSON`.
- **OAuth issuers.** A provider with a `jwksUri` and no `issuer` refuses the
  start (`oauth_provider_issuer_missing`), and a `microsoft` ID token's `iss`
  must be the issuer its `tid` names. `trustedProviders` only decides whether a
  verified address counts as confirmed on an account a provider sign-in
  creates. *Migration:* set `issuer` on every generic OIDC provider.
- **Rate limits.** On a route anyone may call, the account bucket is kept per
  account and client network under a ceiling per account, and a refused request
  takes no token. In mode `username_email` each identifier form gets
  `max(1, floor(capacity / 2))` tokens. Every route that mails an address the
  caller names shares one bucket per recipient and network. In modes with a
  username, every sign-up that names one draws the availability limit, so a
  network signs up at most 10 accounts a minute. *Migration:* review custom
  limits; the defaults need no change.
- **Keys.** A custom `KeyProvider` must answer every purpose with a key of at
  least 256 bits, AES-GCM for `-enc` purposes and HMAC for the others, or the
  start refuses with `keys_unusable`. After a rotation, keep the previous key
  version for about five days ([Usage](./docs/guide/02-usage.md#maintenance-tasks)).
  *Migration:* check a custom provider's keys before you deploy.
- **Stricter verification.** A stored PBKDF2 hash whose iterations times output
  blocks pass 2,000,000 is refused. A passkey assertion that changes its backup
  eligibility answers `webauthn_credential_rejected`. A WebAuthn ceremony whose
  client data says `crossOrigin: true` is refused. *Migration:* none expected.
- **Disabling an account.** `user.disable` ends every pending sign-in, retires
  every held-back reset and mailed link and withdraws a waiting passkey
  recovery. Both `user.disable` and `user.enable` write a `warn` line.
  *Migration:* none; a user who was disabled starts any sign-in again.
- **Plugins.** A plugin route outside `<id>.` and `/x/<id>/` refuses the start
  (`plugin_route_outside_its_namespace`). `ownTables.query` refuses `;`, `\`,
  escape strings, dollar quotes and built-ins that run SQL text or read a
  relation named in text. Every hook gets a frozen copy of its event, and a
  plugin's context and clock are frozen. An `after…` hook that throws after its
  write has committed is logged and the answer is `internal_error`; the write
  stands. A route that declares a per-account limit and answers without calling
  `enforceAccountRateLimit` fails with `internal_error`. The id and route
  namespace `oneTimeToken` are taken by the core. *Migration:* pass SQL values
  as parameters, copy an event field before changing it, and call
  `enforceAccountRateLimit` on every path of such a route.
- **Exported types gain members.** `EmailMessage` gains `email_change_notice`
  (sent by default), `passkey_recovery`, `passkey_recovery_started` and
  `passkey_recovery_completed`, and `request_for_unknown_address` can name
  `passkey_recovery`. `RevokeReason` gains `factors_changed` and
  `passkey_recovery`, `TRUST_LEVEL_EVENTS` gains `factor_change`, and
  `VelveErrorCode`, `StartupErrorCode`, `User` (`recoveryDisabledAt`) and
  `WebAuthnCredential` (`attestationVerified`) gain members. *Migration:* extend
  exhaustive switches, and write a template for every new mail kind.
- **`maintenance.resealSecurityState`** on an account with a broken seal needs
  `recoveryDisabled` and, where a list is set, `authenticatorAllowlist` stated
  explicitly (`security_state_recovery_switch_unconfirmed`,
  `security_state_authenticator_allowlist_unconfirmed`). *Migration:* state
  both when you reseal.

### Added

- `auth.oneTimeToken.resolve`, which reads a mailed token without spending it.
- A notice to the previous address when an address change commits, and the
  `afterEmailChange` hook.
- A per-account switch that turns recovery off: `user.disableRecovery` and
  `user.enableRecovery`.
- Recovery to a new passkey through the address and a recovery code, with a
  waiting period: `webauthn.recovery`, the `/passkey-recovery/*` routes,
  `auth.passkeyRecovery` and the `afterPasskeyRecoveryStart` hook.
- `webauthn.requireDiscoverableCredential`, which accepts only discoverable
  passkeys with user verification.
- Verified attestation and an authenticator allowlist per account:
  `webauthn.attestation`, `user.limitAuthenticators` and
  `user.liftAuthenticatorLimit`, and the code `authenticator_not_allowed` (403).
- An optional proof of work for request routes and repeated failed sign-ins:
  `rateLimit.proofOfWork`, `GET /proof-of-work/challenge`, the
  `Velve-Proof-Of-Work` header, the code `proof_of_work_required`, and a solver
  in the client with the worker `@velve/auth/client/proof-of-work-worker`.
- `X-Content-Type-Options: nosniff` on every answer.
- Two guide chapters: [Lessons learned](./docs/guide/05-lessons-learned.md) and
  [Leaving Velve Auth](./docs/guide/06-leaving-velve-auth.md). The
  documentation now lives in `docs/guide/` and `docs/decisions/`.

### Fixed

- A sign-in that matched a bcrypt hash with a password longer than 72 bytes
  rehashed the submitted bytes, and the real password stopped working.
- A malformed WebAuthn response, and a NUL byte in a passkey label, answered
  500, the former after its challenge was spent.
- A second-factor passkey challenge could be finished by another pending
  sign-in of the same account. It is now bound to the one that started it
  (migration 10).
- `maintenance.sweep()` carried every deleted row into the process and deleted
  rate buckets at their expiry by the database clock. It counts in the database
  and keeps a bucket an hour past its expiry.
- A sign-up now deletes the session row the browser presented.
- `user.enable` was not logged.

### Security

Each of these affects every 2.x version and is fixed in 3.0.0. Advisories
follow the release.

- A passkey registration could make the server fetch a URL the client chose,
  named in its attestation certificate.
- A session that proved only the password could add or remove factors after the
  owner enrolled a second factor, and removing or adding a factor kept every
  other session alive.
- A mailed reset or a recovery-code reset on an account with a second factor
  signed in without that factor.
- An account created at an address its creator did not own kept the creator's
  passkeys, identities and sessions after the real owner confirmed the address,
  and an OAuth sign-in could join an existing account by its address.
- On the branch for an unknown address, the caller's raw text reached the mail
  callback as the recipient.
- A request body, an OAuth redirect path, a passkey label and a provider answer
  had no size limit.
- Without `connectionAddress` every client shared one rate-limit bucket per
  route, and a stranger could keep one account's password sign-in refused.
- The plugin SQL check could be bypassed, plugin routes received the caller's
  tokens, and plugins could change state the core and other plugins share.
- Pending sign-ins, held-back resets and mailed links survived `user.disable`
  and could be completed after `user.enable`.
- Side paths told known from unknown accounts: sign-up probed usernames faster
  than the availability check, and the recovery-code reset ran different
  statements.
- Reset routes ran the key derivation before checking the link or code.
- The `microsoft` provider accepted an ID token whose issuer did not match its
  tenant, and a generic provider without `issuer` accepted any issuer.
- A custom key provider could supply short keys, a stored PBKDF2 hash could set
  an unbounded cost, and a passkey could change its backup eligibility.
- The publish workflow could publish from any branch, and its actions were not
  pinned to a commit.

### Known limits

- `username.change` can still tell, in a bounded way, whether a name is taken:
  a few probes per account within the route's limit.
- An imported password under 8 characters cannot sign in; its user resets it.

## [2.0.2] - 2026-11-30

Documentation only. No change to the code, the schema or the configuration.

### Changed

- The README and usage examples pass `connectionAddress` to `toWebHandler`, so
  each client gets its own address rate-limit bucket.
- The README states the project status, mentions the optional `hash-wasm` peer,
  and no longer presents the legacy hash verifiers as a migration path.
- The security guide lists two known limitations: the per-account password
  sign-in bucket can be used to block password sign-in for one account, and the
  Microsoft provider accepts ID tokens from every tenant.
- `SECURITY.md` gives a first-response target of 7 days and a supported
  versions table.
- New `ROADMAP.md` with the plan for 3.0.0.

## [2.0.1] - 2026-10-17

A patch release. No migration, no breaking change, no new configuration.

### Fixed

- A correct password could be answered with `401 invalid_credentials` while a
  background rehash of the same account ran during a second, concurrent
  sign-in. The rehash now keeps the seal's components version when only the
  password hash and its key version change.
- A sign-in waiting for the KDF semaphore could be refused up to about a
  millisecond before its five-second wait limit. The refusal now happens only
  once the limit is reached.

## [2.0.0] - 2026-10-11

A security release, prepared as 1.2.0 and never published under that number.
It ships as a major version because some fixes can stop an existing
installation from starting or an existing caller from compiling. Every
installation should upgrade. Back up the database first: migration 4 has no
downgrade.

### Removed

- The subpaths `@velve/auth/postgres-js`, `@velve/auth/neon` and
  `@velve/auth/import`. They exported nothing.
- `auth.user.findByEmail` in identity mode `username`. Use `findByUsername`.

### Changed

- The security state holds against someone who can write to the database but
  does not have the root key. Migration 4 deletes every session, open link,
  pending sign-in and WebAuthn challenge, so every user is signed out once.
  Stop every 1.x instance before you migrate.
- A custom `KeyProvider` must answer the new purposes `state-mac` and
  `token-mac`, each with its own key of at least 256 bits.
- Existing accounts are sealed by `maintenance.sealSecurityState()`, run with
  `securityState.sealing: "migrating"`. Switch to `"required"` afterwards.
- The start refuses more configurations: eight new `VelveStartupError` codes,
  Argon2id parameters above their ceilings, and a `session.absoluteTimeout`
  above 400 days.
- The sign-in, session and user hooks run on every way in, not only on OAuth.
  `beforeSessionRevoke` runs on more revocations. A hook that throws now
  refuses the operation.
- New rate-limit defaults. Without a configured `log`, weakenings and the
  default route alarm go to `console.warn`.
- `session.cookieName` is honoured. Setting it signs every user out once.
- `auth.pending.cancel` takes the call fields and runs the origin check and
  the rate limit of its route.
- An account holds at most 20 passkeys and 10 identities. Past the limit the
  answer is `passkey_limit_reached` or `identity_limit_reached` (HTTP 409).
- The stored WebAuthn signature counter keeps the highest value seen.
- Exported types gain members: `StartupErrorCode`, `RevokeReason`,
  `VelveErrorCode`, `KeyPurpose`, a required
  `HttpEnvironment.sessionCookieName`, the namespace types, and
  `maintenance`.
- Published from GitHub Actions through npm trusted publishing, with a
  provenance attestation.

### Security

- Every sign-in replaces the session the request presented.
- The background password rehash runs after the response.
- Two concurrent `password.set` or `password.change` calls on one account can
  no longer both succeed.
- Timing fixes for malformed identifiers and stored hashes the verifier would
  refuse before deriving.
- The recovery-code reset counts per account and before the KDF.
- Every route has an address rate limit, and every weakening is reported at
  start.
- A parameter sent in two sources is refused, only the OAuth callbacks
  redirect, and a malformed row identifier is answered like a missing row.
- Every repository method that reaches rows by owner takes an actor.

## [1.1.0] - 2026-09-20

### Added

- `oauth.identifiersForNewAccount`, so a provider sign-in can create an
  account in identity mode `username_email`.

## [1.0.0] - 2026-09-12

First stable release. The prereleases `1.0.0-next.1` and `1.0.0-next.2`
(2026-09-11) came before it.

[Unreleased]: https://github.com/velve-dev/velve-auth/compare/v3.0.0...HEAD
[3.0.0]: https://github.com/velve-dev/velve-auth/compare/v2.0.2...v3.0.0
[2.0.2]: https://github.com/velve-dev/velve-auth/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/velve-dev/velve-auth/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/velve-dev/velve-auth/compare/v1.1.0...v2.0.0
[1.1.0]: https://github.com/velve-dev/velve-auth/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/velve-dev/velve-auth/releases/tag/v1.0.0
