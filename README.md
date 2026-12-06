![Velve Auth](https://raw.githubusercontent.com/velve-dev/velve-auth/main/assets/banner.png)

# @velve/auth

> **Legacy.** 3.0.0 is the final release. This repository will be archived on
> 2027-02-05 and gets no fixes after that date. It has not been independently
> audited.

Authentication for TypeScript and PostgreSQL that answers one question: who is signed in.

[![CI](https://github.com/velve-dev/velve-auth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/velve-dev/velve-auth/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@velve/auth)](https://www.npmjs.com/package/@velve/auth)
[![licence](https://img.shields.io/npm/l/@velve/auth)](./LICENSE)
[![node](https://img.shields.io/node/v/@velve/auth)](./package.json)

The library runs in your application's process and keeps your users in your own
PostgreSQL database. It covers passwords, passkeys, TOTP, recovery codes,
magic links, OAuth sign-in and server-side sessions.

## Who it's for

- Applications that run `@velve/auth` today. 3.0.0 fixes the vulnerabilities
  found in 2.x; upgrade to it, then plan your move to another library with
  [Leaving Velve Auth](./docs/guide/06-leaving-velve-auth.md).
- Anyone building authentication who wants a worked reference: the code, the
  [security requirements](./docs/decisions/security-requirements.md) and the
  [lessons learned](./docs/guide/05-lessons-learned.md) stay readable after the
  archive date.

## Who it's not for

- New projects. The library gets no fixes after 2027-02-05, so do not start
  anything new on it.
- Moving users in from another provider. The library verifies bcrypt, scrypt,
  PBKDF2 and Firebase scrypt hashes, but it has no import step, and a hash
  written into the database by hand does not verify.
- Applications that need roles, permissions, organisations or teams from their
  authentication library. This one has none of them.
- Databases other than PostgreSQL. There is no MySQL, no SQLite and no ORM
  adapter.
- Anyone looking for a hosted service, a dashboard, or an identity provider
  (OIDC provider, SAML, SCIM).

## Installing the package

Requires Node 20.19 or newer, PostgreSQL 14 or newer, and a PostgreSQL driver
you supply.

```sh
pnpm add @velve/auth pg
```

Add the optional peer dependency `hash-wasm` (`^4.12.0`) for faster Argon2
with identical results: `pnpm add hash-wasm`.

## A minimal example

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
that imports such hashes from another provider (see
[Usage](./docs/guide/02-usage.md#legacy-password-hashes)):

- Argon2 (`argon2id`, `argon2i`, `argon2d`)
- bcrypt
- scrypt
- PBKDF2 (SHA-256 and SHA-512)
- Firebase scrypt

## Project status

3.0.0 is the final release, and the project is complete as it stands. The
repository will be archived on 2027-02-05; after that date it stays readable,
but no issue, pull request or report is answered and no version is published.
No successor is promised.

The library has not been independently audited.
[Security](./docs/guide/04-security.md) describes what it protects against and
its known limitations, and [CHANGELOG.md](./CHANGELOG.md) what changed in each
release.

## Further documentation

[docs/README.md](./docs/README.md) is the index: the status, the six guide
chapters and a reading order. The [decisions](./docs/decisions/README.md)
explain the ids in code comments, and [CONTRIBUTING.md](./CONTRIBUTING.md) how
to build and test the code.

To report a vulnerability before 2027-02-05, see [SECURITY.md](./SECURITY.md).

## Licence and copyright

Apache License 2.0, copyright Julius Grimm. See [LICENSE](./LICENSE) and
[NOTICE](./NOTICE).
