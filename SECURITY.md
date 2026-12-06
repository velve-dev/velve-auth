# Security policy

`@velve/auth` is legacy. 3.0.0 is its final release, and the repository will be
archived on 2027-02-05.

## Reporting a vulnerability

Reports are accepted until 2027-02-05. Please do not open a public issue for a
security vulnerability. Report it privately in one of two ways:

- GitHub Private Vulnerability Reporting: open the **Security** tab of this
  repository and choose **Report a vulnerability**, or go to
  <https://github.com/velve-dev/velve-auth/security/advisories/new>.
- Email to [me@juliusgrimm.dev](mailto:me@juliusgrimm.dev).

Please include the version you tested, the configuration that matters, the
steps or a test that show the problem, and what an attacker gains. You get a
first response within 7 days.

## Supported versions

| Version | Supported |
|---|---|
| 3.0.x | Until 2027-02-05 |
| 2.x and older | No |

A fix before 2027-02-05 is released as a 3.0.x version. After that date there
are no fixes of any kind, and the code stays readable as a reference only.

3.0.0 fixes several vulnerabilities of the 2.x versions; see
[CHANGELOG.md](./CHANGELOG.md#300---2026-12-07). Every 2.x installation should
upgrade to 3.0.0 or move to another library;
[Leaving Velve Auth](./docs/guide/06-leaving-velve-auth.md) describes how.
