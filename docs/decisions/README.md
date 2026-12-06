# Decisions

The rules behind the identifiers cited in `src/` and `test/`. A comment such as
`//changing a password needs to make all sessions invalid (S-FIX-6)` points to the line
that states the rule.

## Identifier kinds

- `S-` is a security requirement: something that must hold. The word after `S-` names
  its area, such as `TIM` for timing or `RATE` for rate limits.
- `L-` is a decided gap: a point that could have gone either way, and the side the
  library took.
- `E-` is a design decision: how the library is built and why.

Every identifier is defined by exactly one line of the form
``- **<id>** — <the rule, in one present-tense sentence>``. An identifier is never
renumbered or reused. The numbering has gaps: before 3.0.0 the decision log was
shortened to the entries the code and the tests still rely on.

## Which file holds what

| File | Holds |
|---|---|
| [security-requirements.md](security-requirements.md) | every `S-` line, grouped by area |
| [decided-gaps.md](decided-gaps.md) | every `L-` line |
| [design-decisions.md](design-decisions.md) | every `E-` line, in the order they were made |

## Citations in code

A comment in `src/` states what must hold, in one lower-case sentence, and may end
with one identifier in parentheses when the code is the way it is because of that
line. `pnpm check:decision-refs` reads every Markdown file in this folder and fails
when a comment in `src/` cites an identifier that no line defines, or brackets
something shaped like a citation that is not one.

Tests cite identifiers in their names or comments. `test/requirement-coverage.test.ts`
fails when a security requirement is named by no test file and is not listed there
with a reason.

## Reading order

Start with the security requirements: they are the shortest way to see what the
library promises. Use the design decisions as a reference, by searching for the id a
comment cites. The [guide](../README.md) explains the same rules in prose.
