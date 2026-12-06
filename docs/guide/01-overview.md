# Overview

In this chapter: what the library does and leaves out, the terms the other
chapters use, and one password sign-in from request to session.

`@velve/auth` is an authentication library for TypeScript and PostgreSQL. It
answers one question: who is signed in. It runs inside your application's
process, keeps its data in your PostgreSQL database, and talks to nothing else
except the OAuth providers you configure.

Read [usage](02-usage.md), [architecture](03-architecture.md) and
[security](04-security.md) next. [decisions](../decisions/README.md) explains the ids in code
comments.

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

No roles, permissions, organisations, teams or profile data: keep those in your
own tables, keyed on the user id. No identity provider (OIDC, SAML, SCIM), no
database but PostgreSQL, no email delivery, no CORS headers and no hosted
service.

## Core terms

**User.** One row in `velve.user`: an id, an optional email address, an
optional username, and timestamps such as `email_verified_at` and
`disabled_at`. The identity mode decides which names exist: `"email"`,
`"username"` or `"username_email"`. A database CHECK constraint and the
TypeScript type of the instance both follow the mode.

**Session.** One row in `velve.session`, found by the SHA-256 of the random
token in the cookie. It has an idle deadline (7 days by default) and an absolute
one (30 days), and every request reads it from the database.

**Actor.** A branded value that proves who is acting. See
[the actor principle](04-security.md#the-actor-principle).

**Hash families.** Passwords use Argon2id, stored as an encrypted PHC string;
legacy schemes are only verified. Lookup tokens (sessions, one-time tokens,
pending authentications, challenges, OAuth state) are stored as SHA-256. Keyed
values (recovery codes, the account rate key, the seal, token bindings) are
HMAC-SHA256 under a purpose key.

**Pending authentication.** The state between a correct password and the second
factor: a row in `velve.pending_authentication` with its own token in its own
cookie (`__Host-velve_pending`, five minutes). It is never a session, and it
allows at most five attempts.

**One-time token.** A row in `velve.one_time_token` behind an emailed link:
email verification, address change, password reset or magic link. It has a
purpose and an expiry, and a single `DELETE … RETURNING` consumes it, so it
works once.

**Security state and seal.** One HMAC per account in `velve.security_state`
over every way into the account. See [security](04-security.md#the-sealed-security-state).

**Key provider.** Hands out keys. `rootKeyProvider` derives eight versioned
purpose keys from one root key with HKDF-SHA256.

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

Next: [Usage](02-usage.md)
