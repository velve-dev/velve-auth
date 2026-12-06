# Decided gaps

Points that could have gone either way, and the side the library took. Each `L-` line
states what the library does and therefore also what it does not do.
[The decisions index](README.md) explains how the ids are cited.

- **L-1** — There is no response deadline, but a KDF call waits at most 5 seconds for a semaphore place and is then refused with `rate_limited`.
- **L-2** — The PHC string is stored AES-256-GCM encrypted under `password-enc`, so a database dump alone verifies no password and losing the root key loses every password.
- **L-3** — Recovery codes carry the key version of the `token-pepper` HMAC they were stored under.
- **L-4** — A disabled account answers a correct password at sign-in like a wrong one, and an existing session of it resolves to `account_disabled`.
- **L-6** — Every response carries `Cache-Control: no-store` and `Vary: Cookie`.
- **L-7** — A password has at least 8 characters and at most 4096 bytes, with no composition rules.
- **L-8** — An intermediate state between password and second factor allows at most five attempts.
- **L-9** — A regressing WebAuthn `sign_count` is reported, not rejected, and the stored counter keeps the highest value seen.
- **L-10** — Session metadata, the address and the user agent, is stored truncated by default.
- **L-11** — Expired rows are removed by the named operation `maintenance.sweep()`, not by a background timer.
- **L-12** — A pre-created account loses every way in and every session its creator had when somebody else confirms its address first.
- **L-13** — The last way to sign in to an account may not be removed.
