# Usage

## Installation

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

## Configuration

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

| Option | Default | Meaning |
|---|---|---|
| `database`, `identity.mode`, `keys`, `origins` | required | driver, `"email"` / `"username"` / `"username_email"`, key provider, allowed origins |
| `email.send` | required with addresses | receives every message; `message.kind` says which |
| `recoveryCodes` | 10 codes in groups of 5 | required in mode `"username"` |
| `session` | idle `7d`, absolute `30d`, freshness `15m` | deadlines, `cookieName` (starts with `__Host-`), `cookie.sameSite` |
| `password` | Argon2id m=19456, t=2, p=1 | parameters (only upward), `acceptLegacy`, `minimumLength`, `validate`, `concurrentHashLimit` |
| `rateLimit` | 30 per address, 5 per account | token buckets, and `globalPerRoute` for flood alerts |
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

## The HTTP handler

```ts
import { toWebHandler } from "@velve/auth/http";

const handler = toWebHandler(auth, { basePath: "/api/auth" });
export const GET = handler;
export const POST = handler;
```

It takes a Web `Request` and returns a `Response`, and serves every route your
configuration enables, such as `POST /sign-in/password` or `GET /session`. Pass
`connectionAddress` when your runtime knows the client address, so per-address
limits work.

## Who is signed in

```ts
const current = await auth.session.resolveFromHeaders(request.headers);
if (current === null) return new Response(null, { status: 401 });
current.user.id;          // the account
current.session.factors;  // ["password"], ["password", "totp"], ["webauthn"], ...
```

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
`userAgent`. Origin check and rate limits run as over HTTP. The result carries
`sessionToken`, and setting the cookie is then up to you.

```ts
await auth.signIn.password({ email, password, origin: request.headers.get("Origin") });
```

`auth.user.findById`, `findByEmail`, `findByUsername`, `disable`, `enable` and
`delete` have no HTTP route. Call them after your own authorization check.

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
`{ token }`.

## Factors

Enrolling or removing a factor needs a fresh session, one that signed in within
the last 15 minutes by default.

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

A passkey sign-in uses `client.signIn.passkey.start({})` and `finish`. During a
pending sign-in, `client.factor.recovery.verify({ code })` replaces the TOTP
code.

## OAuth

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
`redirectPath`, which must be a path on your site.

## Migrating password hashes from another provider

The library verifies `argon2id`, `argon2i`, `argon2d`, `bcrypt`, `scrypt`,
`pbkdf2-sha256`, `pbkdf2-sha512` and Firebase's `fbscrypt`, and only ever
creates Argon2id. After a successful sign-in with an older hash it rehashes in
the background, after the answer is sent. `password.acceptLegacy` lists the
legacy schemes still accepted, all seven by default.

The schema has the columns an import needs: `user.imported_from`,
`imported_at`, `velve.import_mapping` and `velve.password_reset_required`. There
is no import function in this version, though, and no supported way to write a
foreign hash into `velve.password_credential`: the stored value is encrypted
under the root key and covered by the account's seal, so a row written by hand
does not verify. Until an import step exists, existing accounts cannot be
carried over with their passwords.

## Maintenance

```ts
await auth.migrate();                       // every deploy, before serving
await auth.maintenance.sweep();             // on a schedule, e.g. hourly
await auth.maintenance.sealSecurityState(); // after an upgrade or a key rotation
await auth.maintenance.resealSecurityState({ userId, reason: "ticket 4711" });
```

- `migrate()` applies core and plugin migrations, records them in
  `velve.schema_migration`, and checks that the key ring holds every key
  version stored rows use.
- `sweep()` deletes expired rows from seven tables. There is no timer; call it
  from your scheduler.
- `sealSecurityState()` seals accounts without a seal, rewrites envelopes into
  their bound form, and moves seals and token MACs to the current key version.
  Its report counts what it sealed, rekeyed or refused.
- `resealSecurityState({ userId, reason })` accepts the current state of one
  account with a broken seal. It is an administrator action, after you have
  checked the account.

To rotate the root key, add the new key under a higher version, set
`currentVersion` to it on every process, run `sealSecurityState()`, and remove
the old version once the report shows no rows under it. To upgrade an estate
whose accounts carry no seal, start with `sealing: "migrating"`, run
`sealSecurityState()`, then switch to `"required"`.

A separate migration job uses `runMigrations` from `@velve/auth/schema`.
