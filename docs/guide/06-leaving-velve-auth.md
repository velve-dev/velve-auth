# Leaving Velve Auth

In this chapter: where Velve Auth keeps its data, why password hashes cannot
simply be copied into another system, three ways to move your users, and what
happens to passkeys, TOTP, recovery codes and sessions. 3.0.0 is the final
release, and the repository will be archived on 2027-02-05; plan the move so
that it is finished, or at least under way, by then.

The SQL below uses the default schema `velve`. If you configured another
`schema`, put its name in place of `velve`.

## Where the data lives

Everything is in one PostgreSQL schema, created by the migrations in
[`migrations/`](../../migrations). Plugin tables are named `<plugin id>_…` and
are your own.

| Table | Holds | Can it move? |
|---|---|---|
| `velve.user` | id, `email`, `email_verified_at`, `username` (as entered), `username_key` (folded), `disabled_at`, `recovery_disabled_at`, `imported_from`, `imported_at`, `allowed_aaguids`, timestamps | Yes, as plain rows |
| `velve.identity` | linked OAuth identities: `provider`, `subject`, `provider_email`, `provider_email_verified`; provider tokens encrypted | `provider` and `subject` yes; tokens no |
| `velve.password_credential` | the password hash, encrypted (`phc`), its `scheme` in clear, `key_version` | No, see below |
| `velve.webauthn_credential` | passkeys: `credential_id`, `public_key`, `sign_count`, `transports`, `aaguid`, backup flags, `label` | Only to a system on the same domain that imports public keys |
| `velve.totp_credential` | the TOTP secret, encrypted | No |
| `velve.recovery_code` | HMACs of the recovery codes | No |
| `velve.security_state` | the seal per account and its session epoch | No, and not needed |
| `velve.session`, `velve.one_time_token`, `velve.pending_authentication`, `velve.webauthn_challenge`, `velve.oauth_flow`, `velve.passkey_recovery`, `velve.rate_bucket`, `velve.totp_used_step`, `velve.proof_of_work_spent` | sessions and short-lived state | No, and not needed |
| `velve.import_mapping`, `velve.password_reset_required` | two tables for an import step that was never built | Empty |
| `velve.schema_migration` | which migrations ran | No |

[Architecture](03-architecture.md) explains how the modules use these tables,
and [Security](04-security.md#hashing-and-encryption) how the values in them
are protected.

## Sealed password hashes

A password is hashed with Argon2id, and the PHC string is then encrypted with
AES-256-GCM under the `password-enc` key your key provider hands out;
`rootKeyProvider` derives that key from your root key. The ciphertext is bound
to its owner, row and column, and the row records the key version it was
written under (L-2). On top of that, the account's seal in
`velve.security_state` covers its sign-in methods, so a credential written into
the table by anything other than the library does not verify (S-INTEG-2).

So a copy of `velve.password_credential` is a column of ciphertext. Without the
keys and the library's own code it is useless to another system, which is what
it was built for: a database dump alone verifies no password.

## Three ways out

All three start the same way: copy the users, and the identities if the new
system uses the same OAuth providers. Keep the Velve Auth `id` beside each new
user, so you can match the two during the move.

Copy an account's identities, and later its password, only where that cannot
reopen [pre-hijacking](04-security.md#unconfirmed-addresses): an account whose
address is confirmed, or one that has no address. An account with an
unconfirmed address may have been created by someone who does not own the
mailbox (S-LINK-4). Copy it without a password, and keep only an identity whose
trusted provider verified that same address (E-3949); its owner proves the
address in the new system with the first mail.

```sql
SELECT id, email, email_verified_at, username, disabled_at, created_at
FROM velve.user;

-- the accounts whose password and identities may move
SELECT id FROM velve.user
WHERE email IS NULL OR email_verified_at IS NOT NULL;

-- identities that may move: of such an account, or proving the account's address;
-- keep a row of the second kind only where its provider is in trustedProviders
SELECT i.user_id, i.provider, i.subject, i.provider_email, i.provider_email_verified
FROM velve.identity i JOIN velve.user u ON u.id = i.user_id
WHERE u.email IS NULL OR u.email_verified_at IS NOT NULL
   OR (i.provider_email_verified AND lower(i.provider_email) = u.email);
```

Copy `email_verified_at` as it is, so the new system asks for a confirmation
before it trusts an unconfirmed address. Copy `disabled_at` as a disabled
account, and leave disabled accounts out of every mail below. An identity keeps
working in the new system when it is stored under the same provider and
`subject`, so those users can sign in with their provider from the first day.

### A new password for everyone

1. Stop sign-ups and sign-ins in Velve Auth, and copy the users and identities.
2. Switch your application to the new system.
3. Send every user who is not disabled a mail from the new system that lets
   them set a new password, and keep the ordinary "forgot password" path open
   for those who miss it.
4. Once the switch has settled, back up the `velve` schema and drop it.

**Pros:** the simplest way. No sensitive value leaves Velve Auth, no code of
Velve Auth runs after the switch, and the move can happen in one step.

**Cons:** every user with a password has to act, and depends on your mail
reaching them. Users who ignore the mail are locked out until they ask for a
reset. An account without an address (mode `"username"`) cannot be mailed at
all; this way leaves it without a way in.

### Lazy migration (recommended)

Run both systems side by side for a period, and let each user's next sign-in
move their password. Only accounts without a second factor move this way.

1. Copy the users and identities, and mark each copied user whose password may
   move (see above) as "password still in Velve Auth".
2. Keep a Velve Auth instance running on the same database and keys. Its HTTP
   routes can be removed; only the server side is needed.
3. When a user signs in to the new system and is marked, or unknown to it,
   check the password with Velve Auth's sign-in server method,
   `auth.signIn.password`. Velve Auth has no separate password check in its
   public API; the sign-in is the check.
4. Move the password only when Velve Auth answers `signed_in`: hash it in the
   new system's own format, store it, remove the mark, and end the session the
   check started. Any other answer moves nothing.
5. After the period, mail every user who is still marked and not disabled as in
   the first way out, then remove Velve Auth and drop the `velve` schema.

`auth.signIn.password` takes the sign-in field of your identity mode (`email`,
`username` or `emailOrUsername`), the `password`, an `origin` from your
`origins` list and the client's `ipAddress`. Pass `ipAddress` to every call;
without a readable one the call refuses with `ip_address_required`. It answers
a right password in one of two ways:

- `status: "signed_in"` with a `sessionToken`, for an account without a second
  factor. Move the password, then end that session with
  `auth.signOut({ origin, ipAddress, sessionToken })`.
- `status: "second_factor_required"` with a `pendingToken`, for an account with
  TOTP, a passkey or recovery codes. Do not move the password: Velve Auth has
  not checked the second factor, and since that factor cannot move, whoever
  holds only the password would arrive in the new system first and could enrol
  a factor of their own. End the pending sign-in with
  `auth.pending.cancel({ origin, ipAddress, pendingToken })`, and treat the
  account as in the first way out: a reset mail from the new system, then the
  owner enrols a second factor again.

Otherwise it throws a `VelveError` whose `code` says why:

- `invalid_credentials` for a wrong password, an unknown name, an account
  without a password and a disabled account alike (L-4, S-ENUM-2). Answer as
  for a wrong password.
- `rate_limited` or `proof_of_work_required` when Velve Auth's limits refuse
  the check. The password is not known to be right or wrong: ask the user to
  try again later, and move nothing now.
- Anything else is a fault; let it surface.

For an unknown name Velve Auth verifies a dummy hash (S-TIM-2), so calling it
for names the new system does not know keeps known and unknown names equally
slow. If you skip that call, the new system's own handling of unknown names
decides the timing, and the difference can tell which names have an account.

Accounts without an address (mode `"username"`) cannot get the mail at the end,
so they move only by signing in during the period; tell them in the application
before it ends. Such an account with a second factor cannot move by either path;
let its owner complete a full Velve Auth sign-in, second factor included,
before you move it, or move it by hand.

A sketch of the check follows. It is not tested code: `beforeSignIn` stands for
the pre-sign-in hook of your new system, and every other name that is not
Velve Auth's is illustrative.

```ts
// sketch only: not tested; replace the illustrative names with your system's
async function beforeSignIn({ email, password, request }) {
  const user = await findUserByEmail(email);
  if (user !== null && !user.passwordStillInVelveAuth) return; // already moved
  const answer = await checkWithVelveAuth(email, password, request);
  if (user === null) return; // asked only so unknown names take as long as known ones
  if (answer === "retry_later") throw new SignInTemporarilyRefused();
  if (answer === "moved") {
    await storePassword(user.id, await hashPassword(password));
    await clearPasswordStillInVelveAuth(user.id);
  }
  // "not_moved": the new system's own sign-in runs and refuses, as the user has
  // no password there yet; a second-factor account waits for its reset mail
}

async function checkWithVelveAuth(email, password, request) {
  const call = { origin: "https://app.example.com", ipAddress: clientAddressOf(request) };
  let result;
  try {
    result = await velveAuth.signIn.password({ ...call, email, password });
  } catch (error) {
    if (!(error instanceof VelveError)) throw error;
    if (error.code === "invalid_credentials") return "not_moved";
    if (error.code === "rate_limited" || error.code === "proof_of_work_required") {
      return "retry_later";
    }
    throw error;
  }
  try {
    return result.status === "signed_in" ? "moved" : "not_moved";
  } finally {
    try {
      if (result.status === "signed_in") {
        await velveAuth.signOut({ ...call, sessionToken: result.sessionToken });
      } else {
        await velveAuth.pending.cancel({ ...call, pendingToken: result.pendingToken });
      }
    } catch (error) {
      log.warn("could not end the Velve Auth sign-in of a migration check", error);
    }
  }
}
```

**Pros:** most users without a second factor notice nothing. No password hash
ever leaves Velve Auth, and the check runs behind Velve Auth's own rate limits
and key derivation limit.

**Cons:** two systems run for the period, and the Velve Auth keys must stay
available until the end. Users with a second factor, and users without a
password, who signed in by passkey or magic link only, never take this path
and get the mail. Velve Auth gets no fixes after 2027-02-05, so keep the period
short and end it near that date at the latest.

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

The lazy migration reaches the same result for every user without a second
factor who signs in, without any of these risks.

## Passkeys and TOTP

**Passkeys.** A WebAuthn credential is bound to the relying party ID it was
registered for, usually your domain, and only the authenticator holds its
private key. `velve.webauthn_credential` stores the public half in the clear:
`credential_id`, `public_key` (a COSE key), `sign_count` and `transports`. A
new system could accept those rows only if it lets you import existing public
keys, which few do, and only if it serves the same relying party ID: the same
domain or a subdomain under it, or, where browsers support Related Origin
Requests, an origin the relying party lists for it. The user handle each
authenticator stores is the Velve Auth user id, so the new system must keep the
mapping from that id to its own user. In practice users register their passkeys
again, ideally at their first sign-in to the new system.

**TOTP.** The secret is encrypted like the password hash, and there is no
supported way to read it out. Users enrol TOTP again in the new system.

**Recovery codes.** Only their HMACs are stored, so they cannot be moved. Users
generate new ones.

## Signed-in sessions

Sessions are not moved: a session row holds only the SHA-256 of a token that
lives in the user's cookie, and the new system issues its own. Every user signs
in again once, which with the lazy migration is also the moment a password
moves.

Next: [Back to the documentation index](../README.md)
