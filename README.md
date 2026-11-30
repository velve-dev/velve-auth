![Velve Auth](https://raw.githubusercontent.com/velve-dev/velve-auth/main/assets/banner.png)

# @velve/auth

Authentication for TypeScript and PostgreSQL that answers one question: who is signed in.

[![CI](https://github.com/velve-dev/velve-auth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/velve-dev/velve-auth/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@velve/auth)](https://www.npmjs.com/package/@velve/auth)
[![npm downloads](https://img.shields.io/npm/dm/@velve/auth)](https://www.npmjs.com/package/@velve/auth)
[![licence](https://img.shields.io/npm/l/@velve/auth)](./LICENSE)
[![node](https://img.shields.io/node/v/@velve/auth)](./package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6)](./tsconfig.json)
[![npm provenance](https://img.shields.io/badge/npm-provenance-0b7285)](https://www.npmjs.com/package/@velve/auth#provenance)

The library runs in your application's process and keeps your users in your own
PostgreSQL database. It covers passwords, passkeys, TOTP, recovery codes,
magic links, OAuth sign-in and server-side sessions.

## Who it's for

- TypeScript applications on PostgreSQL that want their users in their own
  database, with no hosted authentication service in between.
- Projects with bcrypt, scrypt, PBKDF2 or Firebase scrypt hashes. The library
  verifies them and rehashes them to Argon2id on sign-in. There is no step yet
  that imports them from another provider.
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
  connectionAddress: (request) => clientAddressOf(request), // the socket address your runtime reports
});

export const GET = handler;
export const POST = handler;
```

Pass `connectionAddress` so each client gets its own rate-limit bucket. Without
it, every request shares one bucket per route, and one busy client can slow down
everyone. Behind a proxy, list the proxy in `trustedProxies`.

## Password hashes it verifies

New passwords are always hashed with Argon2id. These legacy families are
verified and rehashed to Argon2id after a successful sign-in. There is no step
yet that imports such hashes from another provider (see
[Usage](./docs/usage.md#migrating-password-hashes-from-another-provider)):

- Argon2 (`argon2id`, `argon2i`, `argon2d`)
- bcrypt
- scrypt
- PBKDF2 (SHA-256 and SHA-512)
- Firebase scrypt

## Status

- Current version: 2.0.1.
- The documented API follows semver. Nothing in it changes shape without a new major version.
- This is a young project with few users so far. See [CHANGELOG.md](./CHANGELOG.md).

## Documentation

The four guides take about 30 minutes to read.

- [Overview](./docs/overview.md)
- [Architecture](./docs/architecture.md)
- [Usage](./docs/usage.md)
- [Security](./docs/security.md)
- [Decisions](./docs/decisions.md)
- [Contributing](./CONTRIBUTING.md)

To report a vulnerability, see [SECURITY.md](./SECURITY.md).

## Licence

Apache License 2.0, copyright Julius Grimm. See [LICENSE](./LICENSE) and
[NOTICE](./NOTICE).
