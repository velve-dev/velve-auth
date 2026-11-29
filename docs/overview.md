# Overview

`@velve/auth` is an authentication library for TypeScript and PostgreSQL. It
answers one question: who is signed in. It runs inside your application's
process, keeps its data in your PostgreSQL database, and talks to nothing else
except the OAuth providers you configure.

Read the four files in this order: this one, [architecture](architecture.md),
[usage](usage.md) and [security](security.md). [decisions](decisions.md) is a
lookup index for the identifiers you meet in code comments.

## What it does

- Sign-up and sign-in with a password, a magic link, a passkey or an OAuth
  provider (fourteen are built in, others can be configured).
- A second factor after the password: TOTP, a passkey or a recovery code.
- Database sessions in a `__Host-` cookie, with an idle and an absolute deadline.
- Email confirmation, address change, password reset and password change.
- Verifiers for legacy password hashes (bcrypt, scrypt, PBKDF2, Firebase
  scrypt, older Argon2), rehashed to Argon2id on sign-in. There is no import
  step for them yet.
- An HTTP handler for the Web `Request`/`Response` API, a server method for
  every route, and a typed browser client built from the same route table.
- Plugins that add routes, tables and hooks without write access to the core
  tables.

## What it does not do

No roles, permissions, organisations, teams or profile data. It is not an
identity provider (no OIDC provider, SAML or SCIM). It supports PostgreSQL only,
without an ORM. It does not send email: you get a `send` callback and deliver
the message yourself. It sets no CORS headers and has no hosted service or admin
interface. Keep roles in your own tables, keyed on the user id this library
returns.

## Core terms

**User.** One row in `velve.user`: an id, an optional email address, an
optional username, and timestamps such as `email_verified_at` and
`disabled_at`. The identity mode decides which names exist: `"email"`,
`"username"` or `"username_email"`. A database CHECK constraint and the
TypeScript type of the instance both follow the mode.

**Session.** One row in `velve.session`. The browser holds a random 32-byte
token in a cookie; the database stores only its SHA-256 hash. A session has an
idle deadline (7 days by default) and an absolute deadline (30 days). Every
request resolves the session with one query, so a revoked session or a disabled
account stops working on the next request.

**Actor.** A branded value that proves who is acting. Code can only get one from
a resolved session, a redeemed one-time token or a consumed OAuth flow. Every
repository method that touches a user's rows takes an actor, and the owner
check is part of the SQL `WHERE` clause.

**Hash families.** The library hashes for three reasons and keeps them apart:

- Passwords: Argon2id, stored as a PHC string that is then encrypted. Legacy
  schemes (bcrypt, scrypt, PBKDF2, Argon2i/d, Firebase scrypt) are verified,
  never created.
- Lookup tokens: SHA-256 of a random token, for sessions, one-time tokens,
  pending authentications, WebAuthn challenges and OAuth state.
- Keyed values: HMAC-SHA256 under a purpose key, for recovery codes, the
  per-account rate counter, the account seal and the token bindings.

**Pending authentication.** The state between a correct password and the second
factor: a row in `velve.pending_authentication` with its own token in its own
cookie (`__Host-velve_pending`, five minutes). It is never a session, and it
allows at most five attempts.

**One-time token.** A row in `velve.one_time_token` behind an emailed link:
email verification, address change, password reset or magic link. It has a
purpose and an expiry, and a single `DELETE … RETURNING` consumes it, so it
works once.

**Security state and seal.** Each account has a row in `velve.security_state`
holding an HMAC, the seal, over everything that lets someone in: address,
password, TOTP, passkeys, identities, recovery codes, the disabled flag and a
session epoch. Every change recomputes the seal, and every sign-in checks it.
Someone who can write to the database but has no root key cannot add a way in
without breaking the seal.

**Key provider.** The object that hands out keys. The default,
`rootKeyProvider`, derives eight purpose keys from one root key with
HKDF-SHA256. Keys are versioned, so the root key can be rotated.

## A password sign-in

```mermaid
sequenceDiagram
    participant B as Browser
    participant H as toWebHandler
    participant C as Core
    participant DB as PostgreSQL
    B->>H: POST /sign-in/password
    H->>H: origin check, address rate limit
    H->>C: route handler
    C->>DB: account rate limit (HMAC of identifier)
    C->>C: length check, before any lookup
    C->>DB: find user, read credential and seal
    C->>C: Argon2id verify (dummy hash if no user)
    C->>C: check seal and disabled flag
    alt second factor enrolled
        C->>DB: insert pending_authentication
        C-->>B: second_factor_required, pending cookie
    else no second factor
        C->>DB: insert session, delete presented session
        C-->>B: signed_in, session cookie
    end
    C->>DB: rehash in background if outdated
```

Every failed check answers `invalid_credentials`. The real reason goes only to your
log.
