![Velve Auth](https://raw.githubusercontent.com/velve-dev/velve-auth/main/assets/banner.png)

# @velve/auth

Authentication for TypeScript and PostgreSQL that answers one question: who is signed in.

[![CI](https://github.com/velve-dev/velve-auth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/velve-dev/velve-auth/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@velve/auth)](https://www.npmjs.com/package/@velve/auth)
[![licence](https://img.shields.io/npm/l/@velve/auth)](./LICENSE)
[![node](https://img.shields.io/node/v/@velve/auth)](./package.json)

The library runs in your application's process and keeps your users in your own
PostgreSQL database. It covers passwords, passkeys, TOTP, recovery codes,
magic links, OAuth sign-in and server-side sessions.

## Who it's for

- TypeScript applications on PostgreSQL that want their users in their own
  database, with no hosted authentication service in between.
- New projects, or projects starting their user table fresh. Moving existing
  users in from another provider is not supported yet: the library can verify
  bcrypt, scrypt, PBKDF2 and Firebase scrypt hashes, but there is no import
  step, and a hash written into the database by hand does not verify.
- Teams that want passkeys, a second factor and sessions without building them.

## Who it's not for

- Applications that need roles, permissions, organisations or teams from their
  authentication library. This one has none of them, and none are planned.
- Databases other than PostgreSQL. There is no MySQL, no SQLite and no ORM
  adapter.
- Anyone looking for a hosted service, a dashboard, or an identity provider
  (OIDC provider, SAML, SCIM).

## Installation

Requires Node 20.19 or newer, PostgreSQL 14 or newer, and a PostgreSQL driver
you supply.

```sh
pnpm add @velve/auth pg
```

Add the optional peer dependency `hash-wasm` (`^4.12.0`) for faster Argon2
with identical results: `pnpm add hash-wasm`.

## Example

```ts
import { Pool } from "pg";
import { createVelveAuth, rootKeyProvider } from "@velve/auth";
import { toWebHandler } from "@velve/auth/http";
import { createNodePostgresDriver } from "@velve/auth/pg";

const driver = createNodePostgresDriver(new Pool({ connectionString: process.env.DATABASE_URL }));

const auth = createVelveAuth({
  database: driver,
  identity: { mode: "email" },
  keys: rootKeyProvider({ currentVersion: 1, keysByVersion: { 1: process.env.VELVE_ROOT_KEY! } }),
  origins: ["https://app.example.com"],
  email: { send: async (message) => { /* … */ } },
});

await auth.migrate();

const handler = toWebHandler(auth, {
  basePath: "/api/auth",
  connectionAddress: (request) => clientAddressOf(request), // your helper: the socket address your runtime reports
});

export const GET = handler;
export const POST = handler;
```

`connectionAddress` is required, and `toWebHandler` refuses to start without
it. Return the client's IP address as your platform gives it, usually the
socket's remote address; `clientAddressOf` stands for that code of yours. Rate
limits count per address, so a request it returns `null` for shares one bucket
per route with every other such request. Behind a proxy, list the proxy in
`trustedProxies`.

## Password hashes it verifies

New passwords are always hashed with Argon2id. These legacy families are
verified and rehashed to Argon2id after a successful sign-in. There is no step
yet that imports such hashes from another provider (see
[Usage](./docs/guide/02-usage.md#migrating-password-hashes-from-another-provider)):

- Argon2 (`argon2id`, `argon2i`, `argon2d`)
- bcrypt
- scrypt
- PBKDF2 (SHA-256 and SHA-512)
- Firebase scrypt

## Status

Velve Auth is young and has few users so far. It has not been independently
audited. [Security](./docs/guide/04-security.md) describes what it protects against and
its known limitations, [CHANGELOG.md](./CHANGELOG.md) what changed, and
[ROADMAP.md](./ROADMAP.md) what comes next.

- Current version: 2.0.2.
- The documented API follows semver. Nothing in it changes shape without a new major version.

Velve itself is not a company yet. It is research and development for now, and
the launch comes later.

Support and feedback help a lot at this stage. Open an
[issue](https://github.com/velve-dev/velve-auth/issues) or write to
[hello@velve.dev](mailto:hello@velve.dev). We are also always looking for people
who want to work on Velve for the long term, so if that is you, get in touch.

## Documentation

Four guides, about 20 minutes to read together, plus the decision log that
explains the ids in code comments:

- [Overview](./docs/guide/01-overview.md)
- [Architecture](./docs/guide/03-architecture.md)
- [Usage](./docs/guide/02-usage.md)
- [Security](./docs/guide/04-security.md)
- [Decisions](./docs/decisions/README.md)
- [Contributing](./CONTRIBUTING.md)

To report a vulnerability, see [SECURITY.md](./SECURITY.md).

## Licence

Apache License 2.0, copyright Julius Grimm. See [LICENSE](./LICENSE) and
[NOTICE](./NOTICE).
