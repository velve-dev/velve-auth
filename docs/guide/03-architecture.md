# Architecture

In this chapter: the three layers of the code, what each module of `src/` holds,
how a request moves through them, and what the other top-level folders are for.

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

Each subpath of the package has a folder; [usage](02-usage.md) lists what each
exports. `src/index.ts` also holds the system clock and is the only place that
writes to the console. `src/client` builds one function per route from a static
copy of the route table.

### Inside `src/core`

- `auth`: assembles the instance: configuration, start checks, session and user
  routes, server methods, weakenings and maintenance.
- `db`: the `Driver` interface, `Actor`, branded ids, the account row lock, the
  migrations and their runner, and the session and token repositories.
- `factor`: second-factor and passkey routes, with `pending` (the state before
  the second factor), `totp`, `recovery` and `webauthn` below it.
- `flows`: sign-up, address verification and change, magic link, password reset
  and writing a password.
- `http`: route declarations, validators, router, cookies, origin check,
  redirects, the pipeline, `toWebHandler`, server methods and the error map.
- `identity`: the identity modes, email and username normalisation, user lookup
  and the last-sign-in-method rule.
- `keys`: `KeyProvider`, HKDF, bound AES-256-GCM envelopes, HMAC and
  constant-time comparison.
- `limit` and `net`: the token-bucket rate limiter, client addresses and
  network prefixes.
- `oauth`: providers, PKCE, the flow table, code exchange, claims, linking, and
  the one module that makes outbound requests.
- `password`: Argon2id, legacy verifiers, the length policy, the KDF semaphore,
  the encrypted credential, rehashing and the password routes.
- `plugin`: registration, hooks, plugin migrations and tables, and the plugin
  database role.
- `security-state`: the seal, its alarms, the optional anchor and the limits.
- `session`: tokens, issue, resolution, revocation, freshness and metadata.
- `token`: random bytes, one-time tokens and the token MAC.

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

**Writing account data.** A transaction that writes several user-owned tables
locks the account row first, checks the seal, makes the change and reseals, at
`READ COMMITTED`. [CONTRIBUTING](../../CONTRIBUTING.md#technical-constraints) gives
the lock order.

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
| An id in a comment | `docs/decisions/` |

## The `migrations/` folder

The SQL the runner executes, as plain files for review. A test checks each file
against its TypeScript migration.

## The `test/` folder

About 570 Vitest files run against a real PostgreSQL, named by area
(`session-`, `oauth-` and so on). `pnpm test` runs the `unit` project, then the
`*-race` and `*-concurrency` files one at a time. `pnpm test:release` runs
`*.release.test.ts`. `test/__snapshots__` holds the committed copy of the
shipped type declarations.

## The `tools/` folder

The static checks in the gate, each a `check-*.mjs` script:

- `check:reviewable`: no tracked text file contains a NUL byte that hides it
  from review.
- `check:session-owner`: no SQL updates `velve.session.user_id`.
- `check:lock-order`: every row lock is `FOR NO KEY UPDATE` on `velve.user`,
  written in `src/core/db/lock.ts`.
- `check:token-after-lock`: no transaction reaches `velve.one_time_token` after
  taking the account lock.
- `check:egress`: only `src/core/oauth/outbound.ts` makes outbound requests; no
  other module imports a network built-in, reaches `fetch` or the global object
  other than by a named member, or loads code by a name chosen at run time.
- `check:decision-refs`: every cited `S-`, `E-` or `L-` id has a line in
  a file of `docs/decisions/`.
- `check:sql-collapse`: no `--` comment swallows the rest of a statement.

`check:release-tag`, `check:release-tier`, `check:published-version` and
`dist-tag.mjs` serve the release. `start-dex.sh` starts the OIDC provider the
tests sign in through.

## The `.github/workflows` folder

- `ci.yml`: the gate on every push and pull request, on three Node and
  PostgreSQL pairs.
- `nightly.yml`: the statistical tests and a dependency audit, every night.
- `release-tier.yml`: the slow release cases on every push to `main` and nightly.
- `release.yml`: on a version tag, the gate, both slow tiers and the tag check.
- `publish.yml`: on a push to `main` that raises the version, the gate and the
  release tier, which pack the tarball; then a job in the `npm-publish`
  environment that holds only the OIDC token publishes that tarball; after it, a
  job that holds only `contents: write` and runs no action writes the tag, and a
  job without write access checks the registry.

Next: [Security](04-security.md)
