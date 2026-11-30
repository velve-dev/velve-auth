# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/velve-dev/velve-auth/compare/v2.0.2...HEAD
[2.0.2]: https://github.com/velve-dev/velve-auth/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/velve-dev/velve-auth/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/velve-dev/velve-auth/compare/v1.1.0...v2.0.0
[1.1.0]: https://github.com/velve-dev/velve-auth/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/velve-dev/velve-auth/releases/tag/v1.0.0
