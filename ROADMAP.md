# Roadmap

What we plan to change next. Plans can move; [CHANGELOG.md](./CHANGELOG.md)
records what actually shipped.

## 3.0.0

A major version, because several of these changes can stop an existing
installation from starting or change how it answers.

- **Require `connectionAddress`.** Without it, every request shares one
  address bucket per route. `toWebHandler` will refuse to start without it, or
  at least warn loudly at start.
- **Key the password sign-in bucket on account and address.** Today it is keyed
  on the account alone, so anyone who knows an email address or username can
  block password sign-in for that account
  ([security](./docs/security.md#password-sign-in-can-be-blocked-for-one-account)).
- **Check the Microsoft ID token issuer against the tenant.** Today the
  `microsoft` provider accepts tokens from every tenant
  ([security](./docs/security.md#microsoft-sign-in-accepts-every-tenant)).
- **Reduce the scope, so the library stays maintainable.** Fewer built-in OAuth
  providers than today's fourteen, and a smaller plugin system or none.
- **Trim the decision-id comments in the source.** Keep an id where the reason
  is not visible in the code, and drop the rest.
- **Remove the `.gitkeep` files from directories that hold other files.**
- **Test names in plain English** that say the behaviour they check, without
  requirement ids in front.

## Release housekeeping

- Publish 2.0.2 with the documentation and packaging fixes. The 2.0.1 tarball
  on npm also contains `DOCUMENTATION.md` and `CASE-STUDY.md`; the current
  `files` list in `package.json` already leaves them out.
- Deprecate the 1.x versions on npm and point to 2.x, since 2.0.0 was a
  security release.
- Remove the `next` dist-tag, which still points at `1.0.0-next.2`.
