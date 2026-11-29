# Architecture

## The layers

Calls only go downward through three layers.

1. **Entry points**: `src/index.ts`, `src/http`, `src/client`, `src/pg`,
   `src/schema` and `src/testing`. They mostly re-export.
2. **The instance** in `src/core/auth`. `createVelveAuth` reads the
   configuration, refuses an unsafe one, builds every feature module and joins
   their routes into one route table.
3. **Feature modules** in `src/core/*`. Each owns its tables, SQL and routes,
   and they share the database, key, HTTP and security-state modules.

Every operation is a **route**: a declaration with a name, method, path, input
validator, the error codes it may return, the caller it needs (`anonymous`,
`session` or `pending`), whether the session must be fresh, whether the origin
is checked, and its rate limits. One declaration produces three things: the
HTTP endpoint `toWebHandler` serves, the server method on the instance
(`auth.signIn.password(...)`) and the client method (`client.signIn.password(...)`).

HTTP calls and server calls run the same pipeline in
`src/core/http/pipeline.ts`: origin check, per-address rate limit, caller
resolution, then the handler. The handler spends the per-account rate limit
itself, because only it knows the account.

## `src/`, module by module

### Entry points

Each subpath of the package has a folder; [usage](usage.md) lists what each
exports. `src/index.ts` also holds the system clock and is the only place that
writes to the console. `src/client` builds one function per route from a static
copy of the route table.

### `src/core`

- `auth`: assembles the instance: configuration types, start checks, the
  session and user routes, the server-method tree, reported weakenings and the
  maintenance calls.
- `db`: the `Driver` interface, `Actor`, branded ids, identifier checks, the
  account row lock, the migration runner and the schema status check.
- `db/migrations`: the core migrations as TypeScript strings.
- `db/repositories`: the session and one-time-token repositories and a generic
  repository for user-owned rows.
- `factor`: the second-factor and passkey routes.
- `factor/pending`: the state between password and second factor: its token,
  row, attempt limit and completion into a session.
- `factor/totp`: TOTP secrets, code checks and the guard that accepts a time
  step only once.
- `factor/recovery`: recovery codes, stored as HMACs and usable once.
- `factor/webauthn`: passkey registration and authentication over
  `@simplewebauthn/server`, with credential and challenge storage.
- `flows`: sign-up, address verification and change, magic link, password reset
  and writing a password.
- `http`: route declarations, validators, router, cookies, origin check,
  redirects, the pipeline, `toWebHandler`, server methods and the error map.
- `identity`: the three identity modes, normalisation of email and username,
  user lookup, and the rule that the last sign-in method stays.
- `keys`: `KeyProvider`, `rootKeyProvider`, HKDF, AES-256-GCM envelopes bound
  to their row, HMAC helpers and constant-time comparison.
- `limit`: the token-bucket rate limiter in `velve.rate_bucket`, bucket keys,
  client address resolution and the per-route flood counter.
- `net`: IP address parsing and network prefixes.
- `oauth`: providers, authorization URLs with PKCE, the flow table, code
  exchange, ID token and userinfo claims, linking, and the one module that makes
  outbound requests.
- `password`: Argon2id, the legacy verifiers, PHC parsing, the length policy,
  the KDF semaphore, the encrypted credential, rehashing and the password routes.
- `plugin`: registration and start checks, hooks, plugin migrations and tables,
  and plugin SQL under its own database role.
- `security-state`: the seal's encoding, computing and verifying it, reading it
  with its components, alarms, the optional anchor and the credential limits.
- `session`: session tokens, issue, resolution, refresh, revocation, freshness,
  configuration and stored metadata.
- `token`: random bytes, secret and one-time tokens, and the token MAC that
  binds a stored hash to its owner and purpose.

## How the parts work together

**Starting.** `createVelveAuth(config)` is synchronous and throws
`VelveStartupError` on anything unsafe: no keys, an empty `origins` list, a
username-only mode without recovery codes, a plugin conflict and more.
`await auth.migrate()` then probes the keys, applies core and plugin migrations
and checks stored key versions against the key ring.

**A request.** `toWebHandler` matches the path, parses the body, reads the
cookies, runs the pipeline and returns JSON with the cookies to set. An internal
error is translated in `src/core/http/error-map.ts`, the only place that decides
what a caller learns.

**Writing account data.** A transaction that writes more than one user-owned
table first locks the account row (`FOR NO KEY UPDATE`, written only in
`src/core/db/lock.ts`). It checks the seal, makes the change, computes the new
seal and raises its version, all at `READ COMMITTED`. A redemption is the
exception: it consumes its token row first, because only that row names the
account.

**Reading a session.** One query reads the session, user and seal rows by token
hash and checks both deadlines, the token MAC and the session epoch.

## Where to find what

| Question | Look in |
|---|---|
| Routes and their inputs | `src/core/*/routes.ts`, `src/client/routes.ts` |
| What an error code tells the outside | `src/core/http/error-map.ts` |
| Options and defaults | `src/core/auth/config.ts`, `src/core/session/config.ts`, `src/core/password/config.ts` |
| Why the start refuses | `src/core/auth/startup.ts` |
| Tables | `src/core/db/migrations/*.ts`, printed in `migrations/` |
| Seal contents | `src/core/security-state/encoding.ts` |
| An id in a comment | `docs/decisions.md` |

## `migrations/`

The SQL the runner executes, as plain files to read: the initial schema, the
identity-mode constraint in three variants, the security-state table and the
token MAC columns. A test checks each file against the TypeScript migration.
`auth.migrate()` applies them; the files are for review.

## `test/`

About 460 test files run with Vitest against a real PostgreSQL. A file name
starts with the area it tests (`session-`, `oauth-`, `security-state-` and so
on). `pnpm test` runs the `unit` project and then `concurrency` (`*-race`,
`*-concurrency`, one file at a time). `pnpm test:release` runs
`*.release.test.ts`. `test/dex` configures the Dex provider for the OAuth
acceptance case, and `test/__snapshots__` holds the committed copy of the
shipped type declarations.
