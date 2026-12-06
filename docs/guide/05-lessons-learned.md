# Lessons learned

In this chapter: the classes of defects that the review before 3.0.0 found in
the 2.x code, why each could happen, and the rule that closed it. It is written
for anyone who builds authentication, with or without this library. Each lesson
has the same shape: what went wrong, why, and the rule now, with the ids of
[the decisions](../decisions/README.md) that state it. The chapter ends with
what we would do again and what we would do differently.

The review ran in packages, one area at a time: sessions, factors, flows, rate
limits and answers, HTTP input, data at rest, plugins and the supply chain. Each
finding started as a failing test. Most of the defects below shipped in 2.x and
are fixed in 3.0.0; the [CHANGELOG](../../CHANGELOG.md#300---2026-12-07) lists
them. A few were found in the review of a fix and never shipped; those are
marked as such.

## Session strength after enrolment

**What went wrong.** A session signed in with the password alone, before the
owner enrolled TOTP, could afterwards generate recovery codes, register a
passkey or remove one, as long as it was still fresh. Whoever held such a
session, for example after a phished password, could give themselves a second
factor and step around the one the owner had just added.

**Why.** The check asked "did this session sign in recently?" and not "did this
session prove what the account now requires?". Freshness measured time; it said
nothing about which factors stood behind the session. The account's
requirements had changed after the session was issued, and nothing compared the
two.

**The rule now.** On an account with a second factor, a change of its ways in
or its password needs a session that proved a second factor; any other session
gets `freshness_required` (S-FIX-10). The session that replaces the caller's
after a change holds the caller's factors and the factor the change proved,
nothing more (E-3954).

## Sessions after factor changes

**What went wrong.** Removing a passkey or TOTP, enrolling a first factor,
regenerating recovery codes and unlinking a provider all kept every other
session of the account alive, and the caller's own session was not reissued.
An owner who removed a lost passkey, or added TOTP because something felt wrong,
left every session an attacker already held untouched.

**Why.** Session revocation was tied to the password: a password change or
reset ended the other sessions (S-FIX-6), so the code treated "the password
changed" as the only event that changes who may be signed in. Every later way
in was added as a feature of its own, and none of them was added to that list.

**The rule now.** Every change of an account's ways in made from a session ends
every session of the account under a new epoch and issues the caller's
replacement in the same transaction (S-FIX-9). Linking a provider is such a
change as well. A removal that names nothing the account holds answers
`factor_not_enrolled` and ends nothing (E-3955), so a typo is not a sign-out.

## What a reset proves

**What went wrong.** Two resets proved less than they granted. A mailed
password reset on an account with a second factor wrote the new password and
signed the browser in, so the mailbox alone replaced password and second factor
together. A reset with a recovery code did the same on an account that also had
TOTP or a passkey. A first fix for the second case gave the session of a
code-only reset the factor `recovery`, which, found in review before it
shipped, would have let one leaked code regenerate the codes and enrol TOTP,
taking every way in from the owner.

**Why.** A reset was treated as an ending ("the user is back in") rather than as
a credential with a known strength. The question "which factors did this
request prove?" was never asked of it, so the session it created inherited a
strength nobody had checked.

**The rule now.** On an account with a second factor, redeeming a mailed reset
writes no password and creates no session; it answers `second_factor_required`
and holds the new password back, sealed, until the second factor completes
(S-FIX-7, S-FIX-8). A reset with a recovery code is held back the same way when
the account also has TOTP or a passkey, and only those complete it (S-FIX-11).
Where the codes are the only second factor, the reset goes through at once and
its session holds only the password (E-3960).

## Where freshness comes from

**What went wrong.** A change of the ways in replaced the caller's session, and
the replacement started a new freshness window and a new absolute deadline. In
review of that fix, every variant of "renew only when the change proves
something" failed: enrolling and removing TOTP in a loop, setting and changing
a password, alternating between two of one's own credentials, or linking a new
provider each kept a session fresh for ever. These loops were found before
release; the 2.x code had no replacement session at all (see the previous
lessons).

**Why.** Freshness is meant to say "the person proved themselves a moment ago".
A credential the session created itself proves nothing new, and every attempt
to tell "a real proof" from "a self-made one" inside a change opened another
path.

**The rule now.** The replacement keeps the caller's sign-in time and absolute
deadline, so no change restarts freshness; only a real sign-in does (E-3959).
The simplest rule was the only one that held.

## Disabling an account

**What went wrong.** `user.disable` kept the account's state in flight. A
pending sign-in waiting for its second factor, a held-back reset, a mailed link
and a waiting passkey recovery all survived a disable, and after `user.enable`
they could be completed as if nothing had happened. The recovery switch, new
in 3.0, had the same gap when it was first reviewed.

**Why.** Disabling was implemented as a flag that session resolution checks.
Everything that was not yet a session lived in other tables, and nobody had
listed them when the flag was added.

**The rule now.** `user.disable` ends every pending sign-in, retires every
held-back reset and mailed link, and withdraws a waiting passkey recovery, so
nothing begun before it completes after `user.enable` (E-3975, E-3989). Turning
recovery off ends every pending authentication and cancels a waiting recovery
(E-3747, E-3774). When you add a state that can turn into a session, add it to
the disable path in the same change.

## Rate-limit buckets

**What went wrong.** Four separate defects:

- Without `connectionAddress`, the HTTP handler could not see the client
  address, so every request shared one bucket per route. A burst of 30
  requests, then one every two seconds, from anyone kept everyone out of that
  route. Earlier READMEs did not pass the option.
- The account bucket of password sign-in was drawn even when the request was
  refused, and it was keyed on the account alone. A stranger who sent one
  request every few minutes kept the owner's correct password answered with
  429.
- In mode `username_email` the address and the username each had a full
  account bucket, which doubled the guesses per account. The first fix halved
  the capacity, which turned the default of 5 into 2.5; the bucket column
  stores whole tokens, so every password sign-in in that mode answered 500
  under the default configuration. That fix was caught in review and never shipped. Its tests had
  used only even or very large capacities.
- The account bucket key is an HMAC under the token pepper. Rotating the key
  started every bucket and every proof-of-work failure counter afresh, so a
  rotation was a free reset for an attacker.

**Why.** A rate limit is a shared resource, and each of these treated it as
private to the legitimate caller. A limit that anyone can drain is a lockout;
a limit that a routine operation resets is no limit. Arithmetic on limits was
tested with friendly numbers only.

**The rule now.** `toWebHandler` refuses to start without `connectionAddress`
(E-3858), and a server call to a route with an account bucket needs
`ipAddress` (E-3861). A refused draw takes no token (E-3857). On a route anyone
may call, the account bucket is kept per account and client network (S-RATE-12),
under a ceiling per account (E-3856). Each identifier form gets a whole share,
`max(1, floor(capacity / 2))` (E-3992). A rotation keeps drawing the buckets and
counters named under the previous key version while it is held (E-3993). Mails
to one recipient share one bucket across routes (E-3859). The ceiling can still
be emptied by someone with many networks;
[Security](04-security.md#blocking-by-rate-limits) says how far.

## Enumeration side paths

**What went wrong.** The main routes answered known and unknown accounts alike,
but side paths did not. Sign-up with a taken username answered at 30 requests a
minute, while the availability check was limited to 10, so names could be
probed three times faster by signing up. The recovery-code reset ran one SQL
statement more for a known address than for an unknown one, which a database
observer, an anchor plugin or careful timing could tell apart.

**Why.** Enumeration resistance was designed and tested per route, by comparing
answers. An oracle is any difference: a rate, a statement count, a call to a
plugin, a timing. Comparing response bodies does not see those.

**The rule now.** Every sign-up that names a username draws the availability
bucket before the name is looked up, free or taken (E-3991). A recovery-code
reset checks the code read-only before the lock and the KDF, so a wrong code
runs the same statements for a known and an unknown address (E-3979). One
bounded oracle remains: `username.change` in a signed-in session can still tell
whether a name is taken, a few times per account within its route limit.

## Cheap checks first

**What went wrong.** The password reset and the recovery-code reset derived the
new password with Argon2id before they checked the link or the code, so every
invented link cost the server a full key derivation. In review of a later
change, the reset's length check had moved after the account lookup, which
made its timing depend on the account again; that one never shipped. A stored
PBKDF2 hash with a large
output length multiplied the work of one verification.

**Why.** Code is written in the order a person thinks about the operation:
"take the new password, then store it". Defensive order is the reverse: refuse
on what costs nothing first, and spend only for a request that has earned it.

**The rule now.** A reset refuses a link with no standing row, and a
recovery-code reset a code no account holds, before deriving anything (E-3979).
The length check depends only on the input and runs before the user is resolved
(S-DOS-2). A stored PBKDF2 hash is refused before deriving when its iterations
times its output blocks pass 2,000,000 (E-3973).

## Input limits everywhere

**What went wrong.** The handler read a request body of any size into memory.
An OAuth `redirectPath` of any length was stored in the flow row, and a passkey
label of a megabyte was stored too, while a NUL byte in a label answered 500.
A JSON body that named a field twice was read as its last value, so two parsers
could disagree about one request. A malformed WebAuthn response answered 500
after its challenge was already spent. An OAuth provider's answer was read
without a size limit. An unhandled error was logged with its message, which can
quote what the caller sent.

**Why.** Each route validated the fields it cared about, and nothing bounded the
request as a whole. Limits were treated as a property of individual fields, not
of the boundary.

**The rule now.** The body is read as a stream and refused with 413 past 64 KiB
(E-3962). A redirect path holds at most 2048 characters (E-3963). Every string
is refused when it holds a NUL byte or a lone surrogate, and a label holds one
to 64 visible characters (E-3964). A duplicate JSON key is refused (E-3965). A
WebAuthn response is validated before the challenge is spent (E-3967). A
provider answer is refused past 256 KiB (E-3983). An unhandled error is logged
by its class, its code and its stack frames, never its message (E-3966). Every
route declares `invalid_input`, `request_too_large` and `internal_error`
(E-3969).

## One recipient per mail

**What went wrong.** On the branch for an unknown address, the reset, magic-link
and recovery requests handed the caller's raw input to the application's send
callback as `to`. Text with a line break, a comma or angle brackets could add
headers or recipients in a mailer that trusts its `to` field. A first strict
fix would have refused every address 2.x had stored with such characters, and
locked those accounts out of sign-in.

**Why.** The known-address branch mailed the stored address; the unknown-address
branch existed only to look the same from outside, so nobody thought of it as
sending mail. And a stricter rule for new input was applied to old data as if
the two were the same.

**The rule now.** The send callback is only ever handed one normalised address,
and text that does not normalise to one answers `invalid_input` (E-3961). An
address that starts with `-` or holds `|` is refused for new and mailed
addresses (E-3981). A lookup still normalises by the 2.x rules, so such an
account signs in; it is never mailed, and the notice is skipped and logged
(E-3968). A change link is normalised again when it is redeemed (E-3980).

## Pre-created accounts

**What went wrong.** Anyone could create an account at an address they did not
own: with a password, without one, or through an OAuth provider that does not
vouch for the address. They could then add a passkey or an identity. When the
real owner later confirmed the address, for example through a magic link, the
creator's passkey, identity and sessions stayed, and the creator held a verified
account. A provider sign-in could also join an existing account automatically
when the addresses matched.

**Why.** An unconfirmed address was treated as the account's address, only
unverified. It is not: until it is confirmed, the account belongs to whoever
made it, and the owner of the mailbox is a different person.

**The rule now.** A provider identity joins an existing account only through a
link from a session of that account; a sign-in with a taken address answers
`identity_link_required` (S-LINK-2, E-3895). Until the address is confirmed, no
factor or identity can be added (E-3951). The first confirmation removes every
way in and every session the creator could have set up (S-LINK-4, L-12), and
only an identity whose trusted provider verified that same address survives it
(E-3949). A mailed reset on an unconfirmed account is its first confirmation
(E-3952).

## Plugin guardrails

**What went wrong.** The check on plugin SQL was meant to keep a plugin on its
own tables. An escape string (`E'\''`) made the scanner misjudge where the
string ended, so a second statement went unseen: `RESET ROLE`, then a delete of
every session. Plugin routes received the caller's session token and could set
cookies. Hook events carried factor lists the core shared between sessions, and
the system clock was a shared mutable object, so one plugin could change what
the core read afterwards.

**Why.** The scanner was a hand-written approximation of how PostgreSQL reads
SQL, and the context objects were passed by reference out of convenience. Both
were treated as a boundary although neither was built as one.

**The rule now.** Plugin SQL with a semicolon or a backslash anywhere is
refused, and escape strings and dollar quotes are read as PostgreSQL reads them
(E-3940, E-3941). A plugin route gets no token and no cookie writer (E-3942).
Every hook gets a deeply frozen copy of its event, shared lists are frozen, and
each plugin has a frozen clock of its own (E-3943, E-3944). The documentation
now says plainly that the SQL check is a guardrail; a hard boundary needs a
database role of its own.

## The release pipeline

**What went wrong.** npm trusted publishing trusts a workflow by its file name.
The publish workflow ran in no deployment environment, so a push to any branch
that ran it could publish a version. Its actions were referenced by tag, not by
commit, in the job that held the publishing token, and that job also installed
the development dependencies and built the package.

**Why.** Trusted publishing removes the long-lived token, which feels like the
whole problem solved. The remaining trust moves to the workflow, its triggers
and every action it runs, and that was not reviewed with the same care as the
code.

**The rule now.** A push to `main` publishes through trusted publishing
(E-3540) from the `npm-publish` environment, which only `main` may deploy to.
Every action is pinned to a commit. The gate and the release tier run in jobs
of their own (E-3542), and the job that holds the token only publishes the
tarball they packed. `test/publish-environment.test.ts` holds the workflow to
this shape.

## Server-side fetches

**What went wrong.** A passkey registration carries the authenticator's
certificate chain. For some attestation formats, the WebAuthn verifier the
library uses fetched the revocation list a certificate in that chain named. The
certificate comes from the client, so any registration could make the server
request a URL the client chose, from inside your network. This was the most
severe finding of the review.

**Why.** The library had a rule and a check that only one module makes outbound
requests (E-1844). The check covered the library's own code, not what a
dependency does when it is called. A verifier that is safe for its common use
was called with input that is attacker-chosen by design.

**The rule now.** Every registration refuses a certificate that names a
revocation list before the verifier sees it (E-3844, E-3854). A chain that
names one is verified as no attestation, and anything that is not read strictly
is refused (E-3855). An attestation counts as verified only without fetching a
revocation list (S-INTEG-13).

## Smaller findings

- A bcrypt match proves only the first 72 bytes of a password. Rehashing after
  such a match stored the submitted bytes as the password, and the real one
  stopped working. A longer match is no longer rehashed (E-3974).
- A passkey assertion could change its backup eligibility, which WebAuthn says
  never changes. Such an assertion is refused (E-3977), and so is a ceremony
  run in a frame of another site (E-3978).
- A passkey sign-in activated a due passkey recovery before its assertion was
  verified. Activation now waits for the verified assertion (E-3957).
- A custom key provider could hand out short keys. The start refuses a key
  shorter than 256 bits for every purpose (E-3972).
- A second-factor passkey challenge was not bound to the pending sign-in that
  started it. It is now, through migration 10 (E-3994).
- The sweep carried every deleted row into the process and deleted rate buckets
  at their expiry by the database clock, while the expiry came from the
  application clock. It counts in the database and keeps a bucket an hour
  longer (E-3970, E-3971).

## What we would do again

- **The sealed security state.** One HMAC per account over every way in made
  "someone wrote to the database" a detectable event instead of a silent
  takeover, and it turned many questions in review into "is this a sealed
  change?", which has a clear answer.
- **Decision ids cited from code.** A comment that ends in `(S-FIX-9)` points
  to one sentence that says why. Reviewers could check a rule against its
  statement, and `check:decision-refs` kept the two from drifting apart.
- **Review in packages, failing tests first.** Each area was reviewed on its
  own, every finding arrived as a test that failed, and each fix was reviewed
  again before it was merged. Several of the defects in this chapter were found
  only in that second review of a fix.

## What we would do differently

- **A smaller scope with fewer modes.** Three identity modes, four ways to
  sign in, three second factors, fourteen OAuth providers and a plugin system multiplied every rule. Most
  defects above sit where two features meet. A library that does less has fewer
  such places.
- **Fewer options.** Every option is a second code path and a second set of
  tests, and several defects lived only in one configuration. Where a value
  must be configurable, a floor and a ceiling should come with it.
- **Model-based tests early.** The lifecycle of an account, with its factors,
  resets, confirmations and sessions, is a state machine. Generated sequences of
  operations against a model would have found the disable, reset and freshness
  defects long before a human reviewer did.
- **An external audit before 1.0.** The library was never independently
  audited. Every release before 3.0.0 shipped on the project's own reviews, and
  most defects in this chapter shipped with them. An outside review before the
  first stable release would have been cheaper than the one that came after.

Next: [Leaving Velve Auth](06-leaving-velve-auth.md)
