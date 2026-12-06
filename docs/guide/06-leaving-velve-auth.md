# Leaving Velve Auth

In this chapter: where Velve Auth keeps its data, why password hashes cannot
simply be copied into another system, three ways to move your users, and what
happens to passkeys, TOTP, recovery codes and sessions. 3.0.0 is the final
release, and the repository is archived on 2027-02-05; plan the move so that it
is finished, or at least under way, by then.

The SQL below uses the default schema `velve`. If you configured another
`schema`, put its name in place of `velve`.

## Where the data lives

Everything is in one PostgreSQL schema, created by the migrations in
[`migrations/`](../../migrations). Plugin tables are named `<plugin id>_…` and
are your own.

| Table | Holds | Can it move? |
|---|---|---|
| `velve.user` | id, `email`, `email_verified_at`, `username` (as entered), `username_key` (folded), `disabled_at`, `recovery_disabled_at`, timestamps | Yes, as plain rows |
| `velve.identity` | linked OAuth identities: `provider`, `subject`, `provider_email`, `provider_email_verified`; provider tokens encrypted | `provider` and `subject` yes; tokens no |
| `velve.password_credential` | the password hash, encrypted (`phc`), its `scheme` in clear, `key_version` | No, see below |
| `velve.webauthn_credential` | passkeys: `credential_id`, `public_key`, `sign_count`, `transports`, `aaguid`, backup flags, `label` | Only to a system on the same domain that imports public keys |
| `velve.totp_credential` | the TOTP secret, encrypted | No |
| `velve.recovery_code` | HMACs of the recovery codes | No |
| `velve.security_state` | the seal per account and its session epoch | No, and not needed |
| `velve.session`, `velve.one_time_token`, `velve.pending_authentication`, `velve.webauthn_challenge`, `velve.oauth_flow`, `velve.passkey_recovery`, `velve.rate_bucket`, `velve.totp_used_step`, `velve.proof_of_work_spent` | sessions and short-lived state | No, and not needed |
| `velve.import_mapping`, `velve.password_reset_required` | columns for an import step that was never built | Empty |
| `velve.schema_migration` | which migrations ran | No |

[Architecture](03-architecture.md) explains how the modules use these tables,
and [Security](04-security.md#hashing-and-encryption) how the values in them
are protected.

## Sealed password hashes

A password is hashed with Argon2id, and the PHC string is then encrypted with
AES-256-GCM under the `password-enc` key, which `rootKeyProvider` derives from
your root key. The ciphertext is bound to its owner, row and column, and the
row records the key version it was written under. On top of that, the account's
seal in `velve.security_state` covers the password, so a credential written
into the table by anything other than the library does not verify (L-2).

So a copy of `velve.password_credential` is a column of ciphertext. Without the
root key and the library's own code it is useless to another system, which is
what it was built for: a database dump alone verifies no password.

## Three ways out

All three start the same way: copy the users, and the identities if the new
system uses the same OAuth providers.

```sql
SELECT id, email, email_verified_at, username, disabled_at, created_at
FROM velve.user;

SELECT user_id, provider, subject, provider_email, provider_email_verified
FROM velve.identity;
```

Keep the Velve Auth `id` beside each new user, so you can match the two during
the move. Copy `email_verified_at` as it is: an address that was never
confirmed may belong to someone other than the person who created the account
([Security](04-security.md#unconfirmed-addresses)), and the new system should
ask for a confirmation before it trusts it. An identity keeps working in the
new system when it is stored under the same provider and `subject`, so those
users can sign in with their provider from the first day.

### A new password for everyone

1. Stop sign-ups and sign-ins in Velve Auth, and copy the users and identities.
2. Switch your application to the new system.
3. Send every user a mail from the new system that lets them set a new
   password, and keep the ordinary "forgot password" path open for those who
   miss it.
4. Once the switch has settled, back up the `velve` schema and drop it.

**Pros:** the simplest way. No sensitive value leaves Velve Auth, no code of
Velve Auth runs after the switch, and the move can happen in one step.

**Cons:** every user with a password has to act, and depends on your mail
reaching them. Users who ignore the mail are locked out until they ask for a
reset.

### Lazy migration (recommended)

Run both systems side by side for a period, and let each user's next sign-in
move their password.

1. Copy the users and identities, and mark each copied user as "password still
   in Velve Auth".
2. Keep a Velve Auth instance running on the same database and root key. Its
   HTTP routes can be removed; only the server side is needed.
3. When a marked user signs in to the new system, check the password with
   Velve Auth's sign-in server method, `auth.signIn.password`. Velve Auth has
   no separate password check in its public API; the sign-in is the check.
4. If Velve Auth accepts the password, hash it in the new system's own format,
   store it, remove the mark, and end what the check started in Velve Auth. If
   it refuses, answer as for a wrong password.
5. After the period, mail every user who is still marked as in the first way
   out, then remove Velve Auth and drop the `velve` schema.

`auth.signIn.password` takes the sign-in field of your identity mode (`email`,
`username` or `emailOrUsername`), the `password`, an `origin` from your
`origins` list and the client's `ipAddress`. It resolves in one of two ways
when the password is right:

- `status: "signed_in"` with a `sessionToken`. End that session with
  `auth.signOut({ origin, sessionToken })`.
- `status: "second_factor_required"` with a `pendingToken`, for an account with
  TOTP or a passkey. The password is right, but Velve Auth has not checked the
  second factor. End the pending sign-in with
  `auth.pending.cancel({ origin, pendingToken })`.

When the password is wrong, the account is disabled or a rate limit is reached,
it throws a `VelveError` whose `code` says which: `invalid_credentials`,
`rate_limited`, `proof_of_work_required` and so on. Velve Auth's own rate
limits keep applying during the check, which is what you want.

Two cautions. First, a user whose account had a second factor in Velve Auth
arrives in the new system with only a password, because TOTP and passkeys do
not move; ask them to enrol a second factor at that first sign-in, before they
can do anything else. Second, Velve Auth refuses a password under 8 characters
at sign-in, so the rare account whose hash was written from elsewhere with a
shorter password can only move by a reset.

A sketch for Better Auth follows. It is not tested code, and the hook and
adapter names are illustrations of the shape, not checked against a version of
Better Auth: Better Auth lets you run code before its email sign-in, and that
is where the check goes.

```ts
// sketch only: not tested, names are illustrative
betterAuth({
  // ...
  hooks: {
    before: async (ctx) => {
      if (ctx.path !== "/sign-in/email") return;
      const { email, password } = ctx.body;
      const user = await findUserByEmail(email);
      if (user === null || !user.passwordStillInVelveAuth) return;

      const proven = await velvePasswordIsRight(email, password, ctx.request);
      if (!proven) return; // Better Auth then answers "invalid credentials" itself

      await storeCredentialPassword(user.id, await hashPassword(password));
      await clearPasswordStillInVelveAuth(user.id);
      // Better Auth's own sign-in now runs and finds the new password
    },
  },
});

async function velvePasswordIsRight(email, password, request) {
  try {
    const result = await velveAuth.signIn.password({
      email,
      password,
      origin: "https://app.example.com",
      ipAddress: clientAddressOf(request),
    });
    const call = { origin: "https://app.example.com", ipAddress: clientAddressOf(request) };
    if (result.status === "signed_in") {
      await velveAuth.signOut({ ...call, sessionToken: result.sessionToken });
    } else {
      await velveAuth.pending.cancel({ ...call, pendingToken: result.pendingToken });
    }
    return true;
  } catch (error) {
    if (error instanceof VelveError) return false; // see error.code: wrong password, rate limited, ...
    throw error;
  }
}
```

**Pros:** most users notice nothing. No password hash ever leaves Velve Auth,
and the check runs behind Velve Auth's own rate limits and key derivation
limit.

**Cons:** two systems run for the period, and the Velve Auth root key must stay
available until the end. Users without a password, who signed in by passkey or
magic link only, never take this path and get the mail at the end. Velve Auth
gets no fixes after 2027-02-05, so keep the period short and end it near that
date at the latest.

### Decrypting the hashes

It is possible in principle to write a script that loads the root key, opens
every `phc` envelope with the library's internal functions, and writes the PHC
strings into the new system. We discourage it:

- The functions it needs are internal. They are not exported by the package,
  so the script has to reach into build output whose layout has no
  compatibility promise, and nothing tests that use.
- It puts the root key and a file or stream of every user's password hash in
  one place. A PHC string can be attacked offline, so that output is the most
  sensitive thing you would ever produce from this database.
- The new system must verify Argon2id with the stored parameters, and every
  legacy scheme your users still carry (bcrypt, scrypt, PBKDF2, Firebase
  scrypt), or those users still need a reset.
- Velve Auth gets no fixes after 2027-02-05, so a problem found in such a
  script is yours alone to solve.

The lazy migration reaches the same result for every user who signs in, without
any of these risks.

## Passkeys and TOTP

**Passkeys.** A WebAuthn credential is bound to the relying party ID it was
registered for, usually your domain, and only the authenticator holds its
private key. `velve.webauthn_credential` stores the public half in the clear:
`credential_id`, `public_key` (a COSE key), `sign_count` and `transports`. A
new system on the same relying party ID could accept those rows, but only if it
lets you import existing public keys, which few do. On another domain they can
never work. In practice users register their passkeys again, ideally at their
first sign-in to the new system.

**TOTP.** The secret is encrypted like the password hash, and there is no
supported way to read it out. Users enrol TOTP again in the new system.

**Recovery codes.** Only their HMACs are stored, so they cannot be moved. Users
generate new ones.

## Signed-in sessions

Sessions are not moved: a session row holds only the SHA-256 of a token that
lives in the user's cookie, and the new system issues its own. Every user signs
in again once, which with the lazy migration is also the moment their password
moves.

Next: [Back to the documentation index](../README.md)
