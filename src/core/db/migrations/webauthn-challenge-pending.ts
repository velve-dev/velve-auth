import type { Migration } from "../migration.js";

export const webauthnChallengePendingSchema: Migration = {
	version: 10,
	name: "webauthn_challenge_pending",
	sql: `/* A passkey challenge a pending sign-in starts as its second factor belongs to that pending
   sign-in and not to the whole account (section 3.6, E-3994). pending_sha256 holds the SHA-256
   of the pending token the start was made with, the hash pending_authentication is keyed by, and
   a finish consumes the challenge only where it equals the hash of the pending token presented,
   so a second pending sign-in of the same account can neither spend nor finish it. Every other
   challenge leaves the column null, and the token MAC binds the hash wherever it is set
   (S-INTEG-9). Adding a nullable column rewrites no row; a second-factor challenge started before
   the migration has no hash, no finish matches it, and it expires within five minutes, so the
   pending sign-in it was started for starts another. */
ALTER TABLE velve.webauthn_challenge
  ADD COLUMN pending_sha256 bytea
    CONSTRAINT webauthn_challenge_pending_sha256_length CHECK (octet_length(pending_sha256) = 32),
  ADD CONSTRAINT webauthn_challenge_pending_names_its_account
    CHECK (pending_sha256 IS NULL OR (purpose = 'authenticate' AND user_id IS NOT NULL));
`,
};
