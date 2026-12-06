# Contributing

Thanks for helping with Velve Auth. A change that breaks these rules is not merged.

## Setup

- Node 20.19 or newer (CI uses `.node-version`), and pnpm 10 (`corepack enable`).
- `pnpm install`
- Tests need PostgreSQL 14 or newer. Point `VELVE_TEST_DATABASE_URL` at an empty database you may write to, for example `postgres://velve:velve@localhost:5432/velve_test`.
- One test signs in through a real OIDC provider. Start it with `./tools/start-dex.sh` (needs Docker, serves on port 5556).

## Commands

```
pnpm build        tsdown, ESM and .d.mts
pnpm typecheck    tsc --noEmit, strict
pnpm lint         biome check, warnings are errors
pnpm format       biome check --write
pnpm test         the blocking test tier
pnpm test:nightly adds the slow statistical cases
pnpm test:release the cases that run before a release
pnpm knip         dead code and unused exports
pnpm gate         everything CI runs, in CI's order
```

The `check:*` scripts are part of the gate; [architecture](docs/guide/03-architecture.md#the-tools-folder) lists them. Run `pnpm gate` before you open a pull request.

## Scope

The library answers one question: who is signed in. No roles, permissions, organisations, teams or profile data. A request for any of those is declined.

## Code style

- Code must read without comments. Name a function for what it does. A comment that explains what the code does is a defect: rename or split instead.
- A comment says what must hold, in one lower-case sentence with no full stop, written `//like this`. At the end it may cite one identifier in parentheses, `(S-FIX-6)` for a security requirement or `(E-233)` for a decision, only when the code is the way it is because of that entry. Every cited `S-`, `E-` or `L-` id must have a line in a file of `docs/decisions/`; `pnpm check:decision-refs` fails otherwise.
- No `any` in the public surface, no `@ts-ignore`, no `console.log`, no dead code, no unused exports.
- Named exports only, no default export.
- Errors carry a stable code. What a caller may learn from an error is decided in `src/core/http/error-map.ts` and nowhere else.

## Technical constraints

- Pure TypeScript, ESM only. No WASM on the required path (`hash-wasm` is an optional accelerator). No native bindings, `postinstall` or downloaders.
- Nothing on the required path uses `node:fs`, `node:worker_threads` or `node:child_process`. Use Web standards: `globalThis.crypto` and `fetch`.
- PostgreSQL 14 or newer, hand-written SQL, no ORM or query builder. The driver is a parameter, never an import.
- Keys come from a `KeyProvider`, never from `process.env` inside the core.
- A transaction that writes more than one user-owned table locks the account row first with `FOR NO KEY UPDATE`, through `src/core/db/lock.ts`, the only file that writes a row lock. `check:lock-order` enforces this.
- A redemption learns its account by consuming a row of `one_time_token`, `pending_authentication`, `oauth_flow` or `webauthn_challenge`, so it consumes that row first and locks the account after.
- `velve.one_time_token` comes before `velve.user` in every transaction: tokens are minted in a transaction of their own, and no transaction that holds the account lock touches that table. The one exception is sign-up, which mints the `email_verify` token in the transaction that creates the account row; no other transaction can see that row yet. `check:token-after-lock` enforces this.
- There are exactly six core dependencies: `@noble/hashes`, `@noble/ciphers`, `bcryptjs`, `otpauth`, `@simplewebauthn/server`, `jose`. Adding another needs a decision recorded in `docs/decisions/design-decisions.md`.

## Changes

- Never work on `main`. Use a branch per change and open a pull request.
- Conventional Commits with a scope and an imperative English subject: `fix(oauth): reject a reused state`. Say what changed and why. One self-contained change per commit.
- Every change comes with tests for the behaviour it adds or fixes. For a security requirement, write the failing test first.
- Update the documentation in `docs/` in the same change, and `docs/decisions/` when you decide something worth keeping.
- A new decision takes the next free number above the highest `E-` id in `docs/decisions/design-decisions.md` and adds one line there in the form `- **E-<number>** — <the rule, in one present-tense sentence>`.
- A check must tell "found nothing" from "found a fault" and from "could not read its input". Before you trust a new check, plant a fault and show that it fails.
- Write in English everywhere.
- Use whatever tools you like. You are responsible for every line you submit and should be able to explain it. Pull requests nobody has read are not merged.

## Secrets

Never commit a key, token or password, and never read or print `.env` files. Add a missing variable's name to `.env.example` and say so. Tests generate their own keys.

## Publishing a version

Maintainers only. A push to `main` that raises the version publishes it through `.github/workflows/publish.yml`. npm trusts that file by name, so two settings outside the repository keep a branch from publishing, and both must stay set:

- GitHub, Settings → Environments: the environment `npm-publish`, with deployment branches limited to `main` alone and no secrets.
- npmjs.com, the package's Trusted Publisher entry (`velve-dev` / `velve-auth` / `publish.yml`): Environment name `npm-publish`; and under Publishing access, "Require two-factor authentication and disallow tokens".

After a stable release that follows a prerelease, remove the dist-tag left behind with `npm dist-tag rm @velve/auth next`; the check after the publish warns about it.

What follows is the manual fallback, run from a clean checkout of `origin/main` with an npm login. The first block checks and tags, the second publishes.

```sh
unset READY \
  && git switch main && git fetch origin main && git merge --ff-only origin/main \
  && test "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" \
  && test -z "$(git status --porcelain)" \
  && npm whoami \
  && pnpm install --frozen-lockfile && pnpm build \
  && VERSION=$(node -p 'require("./package.json").version') \
  && DIST_TAG=$(pnpm run --silent release-dist-tag) \
  && pnpm check:release-tag "v$VERSION" "$DIST_TAG" \
  && pnpm check:release-tier "$(git rev-parse HEAD)" \
  && npm publish --dry-run --access public --tag "$DIST_TAG" \
  && git tag -s "v$VERSION" -m "v$VERSION" \
  && READY="v$VERSION"
```

```sh
test "${READY:-}" = "v$VERSION" \
  && npm publish --access public --tag "$DIST_TAG" \
  && git push origin "v$VERSION" \
  && pnpm check:published-version "$DIST_TAG"
```

If the publish fails, delete the local tag with `git tag -d "v$VERSION"` before running the first block again.
