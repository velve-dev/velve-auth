# Velve Auth documentation

## Project status

`@velve/auth` is legacy. 3.0.0 is its final release. The repository will be
archived on 2027-02-05 and gets no fixes after that date. The library has not
been independently audited.

The code and these documents stay readable as a reference: for anyone who runs
3.0.0 until they move away, and for anyone building authentication who wants to
see how one library answered the same questions. No successor is promised.

## What is here

The guide explains the library in six chapters, about 40 minutes to read
together:

1. [Overview](guide/01-overview.md): what the library does and leaves out, and
   the terms the other chapters use.
2. [Usage](guide/02-usage.md): installation, configuration, every call an
   application makes, and maintenance.
3. [Architecture](guide/03-architecture.md): how the code is laid out and how a
   request moves through it.
4. [Security](guide/04-security.md): what the library protects against, what it
   leaves to your application, and its known limitations.
5. [Lessons learned](guide/05-lessons-learned.md): the classes of defects the
   3.0 review found in the 2.x code, why each happened and the rule that fixed it.
6. [Leaving Velve Auth](guide/06-leaving-velve-auth.md): where the data lives
   and three ways to move users to another system.

The [decisions](decisions/README.md) folder holds every rule an id in the code
cites: the security requirements (`S-`), the decided gaps (`L-`) and the design
decisions (`E-`).

## Reading order

- **You run Velve Auth today.** Read [Leaving Velve Auth](guide/06-leaving-velve-auth.md)
  first, then the [CHANGELOG](../CHANGELOG.md) entry for 3.0.0 if you are still
  on 2.x, and [SECURITY.md](../SECURITY.md) for how long reports are accepted.
- **You build authentication yourself.** Read [Lessons learned](guide/05-lessons-learned.md),
  then [Security](guide/04-security.md) and the
  [security requirements](decisions/security-requirements.md).
- **You want to understand the code.** Read the guide in order, and look up
  the ids you meet in comments in the [decisions](decisions/README.md).
