# Usage

In this chapter: installing and configuring the library, the HTTP handler, the
browser client and the server methods, mails and links, factors, OAuth,
usernames, plugins, error codes, legacy password hashes and the maintenance
calls.

## Installing the package

```sh
pnpm add @velve/auth pg
```

You need Node 20.19 or newer and PostgreSQL 14 or newer. The package is ESM
only, with no install script and no native code. The optional peer dependency
`hash-wasm` speeds up Argon2 with identical results.

| Import | Contains |
|---|---|
| `@velve/auth` | `createVelveAuth`, `rootKeyProvider`, the public types |
| `@velve/auth/http` | `toWebHandler` |
| `@velve/auth/client` | `createVelveClient`, `unwrap` |
| `@velve/auth/pg` | `createNodePostgresDriver` |
| `@velve/auth/schema` | `runMigrations`, `coreMigrations`, `readSchemaStatus`, `assertSchemaUpToDate` |
| `@velve/auth/testing` | `createTestClock` |

A driver is any object with `query(sql, params)` and `transaction(fn)`. The `pg`
driver ships; for another client, write those two functions.

Importing `@velve/auth` changes the process: through `@simplewebauthn/server`,
`reflect-metadata` adds 10 metadata functions to `Reflect` and `tslib` adds 32
helpers named `__…` to `globalThis`, shared with any other copy in your process.
The other entry points change neither.

## Configuring the instance

```ts
import { Pool } from "pg";
import { createVelveAuth, rootKeyProvider } from "@velve/auth";
import { createNodePostgresDriver } from "@velve/auth/pg";

export const auth = createVelveAuth({
  database: createNodePostgresDriver(new Pool({ connectionString: process.env.DATABASE_URL })),
  identity: { mode: "email" },
  keys: rootKeyProvider({ currentVersion: 1, keysByVersion: { 1: process.env.VELVE_ROOT_KEY! } }),
  origins: ["https://app.example.com"],
  email: { send: async (message) => mailer.deliver(message) },
});

await auth.migrate();
```

The root key is at least 32 random bytes in base64url. Generate it once and keep
it outside the database:

```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"
```

A `KeyProvider` of your own must answer every purpose with a key of at least
256 bits: AES-GCM for the `-enc` purposes, HMAC for the others. A shorter key
refuses the start with `keys_unusable`.

| Option | Default | Meaning |
|---|---|---|
| `database`, `identity.mode`, `keys`, `origins` | required | driver, `"email"` / `"username"` / `"username_email"`, key provider, allowed origins |
| `email.send` | required with addresses | receives every message; `message.kind` says which |
| `recoveryCodes` | 10 codes in groups of 5 | required in mode `"username"` |
| `session` | idle `7d`, absolute `30d`, freshness `15m` | deadlines, `cookieName` (starts with `__Host-`), `cookie.sameSite` |
| `password` | Argon2id m=19456, t=2, p=1, `minimumLength` 15 | parameters (only upward), `acceptLegacy`, `minimumLength` ([password length](#password-length)), `validate`, `concurrentHashLimit` |
| `rateLimit` | 30 per address, 5 per account | token buckets, and `globalPerRoute` for flood alerts; [security](04-security.md#rate-limits-and-enumeration-resistance) says how the account bucket is kept |
| `trustedProxies` | none | CIDR ranges whose `X-Forwarded-For` is believed |
| `webauthn` | off | `relyingPartyId`, `relyingPartyName`, `origins`, `userVerification` |
| `oauth` | off | `providers`, `callbackBaseUrl`, `trustedProviders`, `storeTokens` |
| `totp` | issuer from the first origin's host | `issuer`, the name in the authenticator app |
| `securityState` | `{ sealing: "required" }` | `"migrating"` only while sealing an older estate |
| `plugins` | none | routes, tables and hooks of your own |
| `log` | refusal reasons are dropped; weakenings and route alarms go to `console.warn` | where the true reason of a refusal, weakenings and route alarms are written |

Pass a `log` function in production, or you will not see why a sign-in failed.
An option set weaker than its default is reported at start and listed in
`auth.weakenings`.

The defaults suit an account signed in with a single factor at NIST AAL1. For
sessions at AAL2, NIST suggests an absolute deadline of about 12 hours and an idle one of
about one hour:
`session: { absoluteTimeout: "12h", idleTimeout: "1h", idleWriteInterval: "5m" }`
(keep the write interval well below the idle deadline, or a session in use
can still expire).

## Password length

A new password needs at least `password.minimumLength` characters, counted
after NFKC normalisation, and at most `password.maximumLengthInBytes` bytes.
The default minimum is 15, what NIST SP 800-63B asks of a password that is the
only factor. An application can lower it to the floor of 8 and no further; a
lower value is a start error.

The minimum applies only where a password is chosen: sign-up, `password.set`,
`password.change` and both resets. A shorter one is refused with
`password_unacceptable`. It never applies to a password that is presented: a
sign-in, the current password of a change, a stored hash and an imported hash
are checked only against the floor of 8 and the byte ceiling. A user whose
password has 8 to 14 characters keeps signing in with it and meets the
minimum only when choosing a new one.

To keep the minimum of 8:

```ts
createVelveAuth({
  // ...
  password: { minimumLength: 8 },
});
```

That is reasonable where the application requires a second factor of every
account, so the password is not the only thing between an attacker and the
account. The trade-off: a shorter password falls sooner to guessing, so where
any account can sign in with the password alone, those accounts are protected
by less than NIST asks. A minimum below 15 is therefore a weakening: it is
reported at start and listed in `auth.weakenings` as `password`.

## The HTTP handler

```ts
import { toWebHandler } from "@velve/auth/http";

const handler = toWebHandler(auth, {
  basePath: "/api/auth",
  connectionAddress: (request) => clientAddressOf(request), // your helper: the socket address your runtime reports
});
export const GET = handler;
export const POST = handler;
```

It takes a Web `Request` and returns a `Response`, and serves every route your
configuration enables, such as `POST /sign-in/password` or `GET /session`.

`connectionAddress` is required: it returns the client's IP address as your
platform gives it, usually the socket's remote address, which a Web `Request`
does not carry. `toWebHandler` refuses to start without it
(`connection_address_missing`). A port is ignored. A request it returns `null`
or no IP address for shares one bucket per route with every other such
request, and the first one is logged.
Behind a proxy it returns the proxy's address, and `trustedProxies` then
decides whether `X-Forwarded-For` is read.

The handler reads at most 64 KiB of a request body and answers a larger one
with 413 `request_too_large`. No route needs more, so the limit is fixed.

## Who is signed in

```ts
const current = await auth.session.resolveFromHeaders(request.headers);
if (current === null) return new Response(null, { status: 401 });
current.user.id;          // the account
current.session.factors;  // ["password"], ["password", "totp"], ["webauthn"], ...
```

A passkey sign-in records `["webauthn"]` and counts as one factor, whatever the
authenticator verified locally. A magic-link sign-in records `[]`: the mailbox
is not a factor.

## The client

```ts
import { createVelveClient, unwrap } from "@velve/auth/client";

const client = createVelveClient({ baseURL: "/api/auth" });

await client.signUp.withPassword({ email, password });

const signIn = await client.signIn.password({ email, password });
if (!signIn.ok) {
  showError(signIn.error.code); // "invalid_credentials", "rate_limited", ...
} else if (signIn.value.status === "second_factor_required") {
  await client.factor.totp.verify({ code: await askForCode() });
}

await client.signOut({});
```

A call returns `{ ok: true, value }` or `{ ok: false, error }`, and `error.code`
is narrowed to the codes that route can return. It throws `VelveTransportError`
only when no Velve response arrived; `unwrap(result)` throws `VelveError` on a
failure. Cookies travel with the requests, and JavaScript never sees a session
token. The sign-in field is `emailOrUsername` in mode `"username_email"` and
`username` in mode `"username"`.

## Server methods

Every route is also a method on the instance, taking the same input plus
`origin` (required), `sessionToken`, `pendingToken`, `ipAddress` and
`userAgent`. Origin check and rate limits run as over HTTP. A route with an
account bucket needs `ipAddress`, the client's IP address, and refuses without
it (`ip_address_required`). The result carries `sessionToken`, and setting the
cookie is then up to you.

```ts
await auth.signIn.password({
  email,
  password,
  origin: request.headers.get("Origin"),
  ipAddress: clientAddressOf(request), // your helper, as for connectionAddress
});
```

`auth.user.findById`, `findByEmail`, `findByUsername`, `disable`, `enable` and
`delete` have no HTTP route. Call them after your own authorization check.
`disable` keeps the account's sessions, which resolve to nothing until
`enable`. It ends every pending sign-in, retires every mailed reset, sign-in and
recovery link, and withdraws a passkey recovery waiting out its period, so none
begun before it completes after `enable`. Both write a `warn` line with the account id to your `log`.

## Emails and links

`email.send` receives `kind`, `to` and, for links, a `token`. You build a link
to your own page, and that page redeems it:

```ts
send: async (message) => {
  if (message.kind === "password_reset") {
    await mailer.deliver(message.to, `${site}/reset?token=${message.token}`);
  }
  // also: email_verification, email_change, magic_link,
  // sign_up_attempt_on_existing_account, request_for_unknown_address
},

// on the /reset page
await client.password.redeemReset({ token, newPassword });
```

The other redeem calls are `client.email.redeemVerification`,
`client.email.redeemChange` and `client.signIn.magicLink.redeem`, each taking
`{ token }`. The first confirmation of an address ends every session of the
account ([security](04-security.md#unconfirmed-addresses)); redeemed in a session
of that account, the two `email` calls answer with a fresh one. A later
change of address replaces only the confirming session; the account's other
sessions stay, since the address is not a way in.
A change link whose address the current rules would no longer accept as
written, such as one mailed before an upgrade that refuses it, answers
`invalid_token` and leaves the address as it was.

`to` is always one normalised address. A request that names text which does not
normalise to one address, such as a list, a line break or one of
`( ) < > [ ] : ; \ , " |`, or that starts with `-`, answers `invalid_input` and
sends nothing.

2.x stored addresses holding those characters. Such an account still signs in
by its address and can change it, and no new address ever holds one, but
nothing is mailed to it: a confirmation resend answers `address_not_mailable`
(409) and spends its link, and a notice to it, such as the one to the old
address after a change, is skipped and logged as `notice_not_sent` with
`errorClass: "UnmailableRecipient"`. A passkey recovery does not start for it
and answers `passkey_recovery_failed`, as no notice could tell the owner. After
the upgrade, this finds those accounts so you can ask their owners to change the
address (put your `schema` in place of `velve`):

```sql
SELECT id, email FROM velve.user WHERE email ~ '[][()<>:;\\,"|]' OR email LIKE '-%'
```

Each address takes a limited number of mails from one network (5, then one
every 5 minutes, by default) and four times that from all networks together.
A request over the limit sends nothing and answers as if it had. That includes
sign-up: the new account is created and signed in, but gets no confirmation
mail; the user asks for it again later with `client.email.requestVerification`.

## Managing factors

Enrolling or removing a factor needs a fresh session, one that signed in within
the last 15 minutes by default. In modes `"email"` and `"username_email"`,
adding TOTP, recovery codes or a passkey also needs a confirmed address, and
answers `address_not_confirmed` (409) until then. Once the account has a second
factor, the session must have proved one, or the change answers
`freshness_required` (403).

The session a change hands back is no fresher than the one that made it and
expires no later: it keeps the original sign-in time and absolute deadline.
No change starts the 15 minutes again, a password change and a link included;
only a new sign-in does.

Every finished change (`totp.enroll.finish`, `totp.remove`, `recovery.generate`,
`webauthn.register.finish`, `webauthn.remove`, `identity.unlink`) ends every
other session and answers 200 with `session` and `revokedOtherSessionsCount`; the
new session token is in the `sessionToken` field of a server call and in the
cookie over HTTP. Removing a passkey or identity the account does not hold
answers `factor_not_enrolled` (409).

```ts
const enrollment = unwrap(await client.factor.totp.enroll.start({}));
showQrCode(enrollment.otpauthUri);
await client.factor.totp.enroll.finish({ code });

const { codes } = unwrap(await client.factor.recovery.generate({})); // show once

const start = unwrap(await client.factor.webauthn.register.start({}));
const options = PublicKeyCredential.parseCreationOptionsFromJSON(start.publicKeyOptions);
const credential = await navigator.credentials.create({ publicKey: options });
await client.factor.webauthn.register.finish({
  challengeToken: start.challengeToken, response: credential.toJSON(), label: "Laptop",
});
```

A `response` that is not the shape `toJSON()` gives answers `invalid_input`,
and its challenge stays usable. A passkey label holds one to 64 characters, at
least one of them visible, and no control, format (such as a right-to-left
override or a zero-width joiner) or line-breaking character. Any string a route
reads answers `invalid_input` if it holds a NUL byte or a lone surrogate.

A passkey sign-in uses `client.signIn.passkey.start({})` and `finish`. During a
pending sign-in, `client.factor.recovery.verify({ code })` replaces the TOTP
code. An assertion whose backup eligibility differs from the one registered
answers `webauthn_credential_rejected`; a passkey's backup state is updated at
every sign-in, its eligibility never. A ceremony run in a frame of another
site (`crossOrigin: true` in its client data) is refused.

A user who lost the password can reset it with a recovery code, without email:
`client.password.redeemResetWithRecoveryCode({ username, recoveryCode, newPassword })`,
with the sign-in field of your mode in place of `username`. It spends the code,
sets the password, ends the account's sessions and signs the caller in with
`status: "password_reset"`. On an account that also has TOTP or a passkey it
answers `status: "second_factor_required"` instead, as `redeemReset` does, and
`client.factor.totp.verify` or the passkey finishes the reset. An unknown account
and a wrong code both answer `invalid_recovery_code`, before the new password is
derived, so neither costs a key derivation. `redeemReset` likewise refuses a link
with no standing row before it derives.

## OAuth sign-in

```ts
oauth: {
  providers: { google: { clientId, clientSecret } },
  callbackBaseUrl: "https://app.example.com/api/auth/sign-in/oauth/callback",
  trustedProviders: ["google"],
},
```

`client.signIn.oauth.start({ provider: "google", redirectPath: "/home" })`
returns `authorizationUrl`; send the browser there. The provider calls back to
`callbackBaseUrl/google`, and the handler signs the user in and redirects to
`redirectPath`, which must be a path on your site of at most 2048 characters.

A generic OIDC provider (one with a `jwksUri`) needs `issuer`, the value from its
discovery document; without it the start fails with `oauth_provider_issuer_missing`.
For `microsoft` the ID token's `iss` must be the issuer its own `tid` names.
A provider answer larger than 256 KiB is refused as `oauth_provider_error`.

A signed-in user manages linked providers with `client.identity.list`,
`client.identity.link.start({ provider, redirectPath })` and
`client.identity.unlink({ identityId })`, with a fresh session. A link needs a
confirmed address, as a factor does, takes the same round trip as a sign-in,
adds the identity to the current account, replaces the session and ends every
other session. An identity linked anywhere already answers
`identity_already_linked`.

A sign-in never joins an existing account. When a new provider identity reports
an address an account already has, the callback answers `identity_link_required`
(409) and writes nothing; show "sign in to your account and link this provider
there", and the person links it with `identity.link.start` from a signed-in
session. `trustedProviders` only decides whether a verified address counts as
confirmed for an account the sign-in creates, and whether an identity outlives
the first confirmation of its account's address.

An account always keeps one way in: a password, a passkey or a linked identity.
Removing the last one answers `last_sign_in_method`. A confirmed address and
recovery codes do not count. Removing TOTP or the last passkey keeps the
account's recovery codes, and they still reset the password; there is no call
that removes them, only `client.factor.recovery.generate`, which replaces them.

## Username rules

In modes `"username"` and `"username_email"`, `identity.username` sets the
rules. A name is trimmed and NFKC-normalised, shown as entered and compared in a
case-folded form. By default the folded form must match `/^[a-z0-9_-]+$/` and be
3 to 32 characters long, and `reservedNames` is empty. A pattern that does not
match the whole name, or uses a refused flag, is a start error.
`client.username.isAvailable({ username })` answers only whether a name is free
and why not, with its own rate limit (10 a minute per network). Every sign-up
that names a username draws the same limit before the name is looked up, free
or taken, so names cannot be probed faster by signing up and an empty bucket
answers both alike. In modes `"username"` and `"username_email"` a network can
therefore sign up at most 10 accounts a minute. `client.username.change({ newUsername })`
needs a fresh session.

## Writing plugins

A plugin (`VelvePlugin`) has an `id` and can add:

- `routes` named `<id>.…` under `/x/<id>/`; any other name or path refuses the
  start with `plugin_route_outside_its_namespace`, and a name segment every
  object or a promise reads (`then`, `toString`, `constructor`, …) with
  `route_name_segment_reserved`. They always run the origin check and cannot
  replace a core route. The handler gets a
  `PluginRequestContext`: `session`, `ipAddress`, `userAgent`, `plugin` and
  `enforceAccountRateLimit`, but no token and no cookie writer. A route that
  declares a `perAccount` limit must call `enforceAccountRateLimit` on every
  path, refusals included; one that answers without it answers 500
  `internal_error` and logs `route declares an account rate limit it never
  consumed`.
- `migrations` that create tables named `<id>_…`. `migrate()` applies them after
  the core migrations.
- `hooks`: `beforeSignIn`, `afterSignIn`, `beforeUserCreate`,
  `afterUserCreate`, `beforeSessionCreate`, `afterSessionCreate`,
  `beforeSessionRevoke`, `afterEmailChange` and `afterPasskeyRecoveryStart`.
  Every `before…` hook refuses by throwing, and nothing is written.
  `afterUserCreate`, and `afterSessionCreate` during sign-up, run inside the
  transaction that creates the account, so their throw undoes it as well.
  Every other `after…` hook (`afterSignIn`, `afterSessionCreate` elsewhere,
  `afterEmailChange`, `afterPasskeyRecoveryStart`) is told about a write that
  stands: its throw is logged and the answer fails with `internal_error`, and
  no cookie is set. A hook never replaces a response, and it gets a frozen copy
  of its event; copy a field before changing it.
- `errorCodes` named `<id>.…`, `rateLimitRules` for its routes, `dependsOn` and
  a `securityStateAnchor`.

Hooks and routes get a frozen context: read-only repositories, `log`, a clock,
and `ownTables.query(sql, params)`, limited to the plugin's own tables. It runs
one statement: a `;` or `\` anywhere, an escape string (`E'…'`, `U&'…'`) and a
dollar quote are refused, so pass such values as parameters. That limit is a
guardrail, not a sandbox. For a database boundary set either
`pluginDatabaseRole` (plugin SQL runs under `SET LOCAL ROLE`) or
`pluginDatabase` (a driver that logs in as a role without rights on the core
tables). Any name conflict is a start error.

## Error codes

Every refusal has a stable code. `src/core/http/error-map.ts` lists each code
with its HTTP status and message, and is the only place that decides what a
caller sees. The body is `{ "error": { "code": "...", "message": "..." } }`;
`rate_limited` (429) adds `retryAfterSeconds` and a `Retry-After` header. Bad
input is 400, a failed credential 401, a refused origin or a stale session 403,
a conflict 409 and an unexpected fault `internal_error` (500). Each route declares the codes it can return, and the
client narrows `error.code` to them. Every route declares `invalid_input`,
`request_too_large` and `internal_error`, which the handler answers on any
route. A plugin code is `<id>.…` with its own
4xx or 5xx status.

## Legacy password hashes

The library verifies `argon2id`, `argon2i`, `argon2d`, `bcrypt`, `scrypt`,
`pbkdf2-sha256`, `pbkdf2-sha512` and Firebase's `fbscrypt`, and only ever
creates Argon2id. After a successful sign-in with an older hash it rehashes in
the background, after the answer is sent, except after a bcrypt match with a
password longer than 72 bytes: bcrypt proved only the first 72, so the hash
stays bcrypt. `password.acceptLegacy` lists the
legacy schemes still accepted, all seven by default. A PBKDF2 hash verifies
only while its iterations times its output blocks (32 bytes for SHA-256, 64 for
SHA-512) stay within 2,000,000; a 64-byte PBKDF2-SHA256 hash at 600,000
iterations is fine, one at 1,000,001 is not.

The schema has columns for an import (`user.imported_from`, `imported_at`,
`velve.import_mapping`, `velve.password_reset_required`), but the library has no
import step. A hash written into `velve.password_credential` by hand does not
verify, because the stored value is encrypted and sealed.

## Maintenance tasks

```ts
await auth.migrate();                       // every deploy, before serving
await auth.maintenance.sweep();             // on a schedule, e.g. hourly
await auth.maintenance.sealSecurityState(); // after an upgrade or a key rotation
await auth.maintenance.resealSecurityState({ userId, reason: "ticket 4711" });
```

- `migrate()` applies core and plugin migrations, records them in
  `velve.schema_migration`, and checks that the key ring holds every key
  version stored rows use.
- `sweep()` deletes expired rows from eight tables. There is no timer; call it
  from your scheduler. No SQL for the sweep is exported, so a database job
  cannot run it without the library.
- `sealSecurityState()` seals accounts without a seal, rewrites envelopes into
  their bound form, and moves seals and token MACs to the current key version.
  Its report counts what it sealed, rekeyed or refused.
- `resealSecurityState({ userId, reason })` accepts the current state of one
  account with a broken seal. It is an administrator action, after you have
  checked the account.

To rotate the root key, add the new key under a higher version, set
`currentVersion` to it on every process, run `sealSecurityState()`, and remove
the old version once the report shows no rows under it. Keep the old version
for about five days after the switch as well: the account and mail rate buckets
and the proof of work's account failure counters are named under the key, and
while the version just below the current one is still held, a request also
counts against the ones named under it, so a rotation neither refills a bucket
nor empties a counter. A rate bucket refills within a day, but a failure
counter holds up to 100 failures and forgets one an hour, so it can take more
than 100 hours to empty; removing the old version sooner starts those counters
afresh, and a sign-in that should still ask for a proof stops asking. This
covers only the version one below the current: two rotations within that time,
or a jump of more than one version, still start the older buckets and counters
afresh. While the previous version is held, every
account or mail draw and every proof-of-work account check costs one more HMAC
and one more UPDATE; removing the old version ends that cost. To upgrade an estate
whose accounts carry no seal, start with `sealing: "migrating"`, run
`sealSecurityState()`, then switch to `"required"`.

A separate migration job uses `runMigrations` from `@velve/auth/schema`.

Next: [Architecture](03-architecture.md)
