import type { IdentityMode } from "../src/core/db/migrations/identity-mode.js";

interface DeclaredRow {
	readonly method: string;
	readonly path: string;
}

/**
 * Every route the widest configuration serves, written out once. The served table is compared
 * against this list in both directions, so a route added to or dropped from the code fails until
 * this list says the same.
 */
const DECLARED_ROWS: readonly DeclaredRow[] = [
	{ method: "POST", path: "/sign-up" },
	{ method: "POST", path: "/sign-up/passwordless" },
	{ method: "POST", path: "/sign-in/password" },
	{ method: "POST", path: "/sign-in/passkey/start" },
	{ method: "POST", path: "/sign-in/passkey/finish" },
	{ method: "POST", path: "/sign-in/oauth/start" },
	{ method: "GET", path: "/sign-in/oauth/callback/:provider" },
	{ method: "POST", path: "/sign-in/oauth/callback/:provider" },
	{ method: "POST", path: "/sign-in/magic-link/request" },
	{ method: "POST", path: "/sign-in/magic-link/redeem" },
	{ method: "POST", path: "/sign-out" },
	{ method: "GET", path: "/session" },
	{ method: "GET", path: "/session/list" },
	{ method: "POST", path: "/session/revoke" },
	{ method: "POST", path: "/session/revoke-others" },
	{ method: "POST", path: "/session/revoke-all" },
	{ method: "POST", path: "/session/refresh" },
	{ method: "POST", path: "/password/set" },
	{ method: "POST", path: "/password/change" },
	{ method: "POST", path: "/password/request-reset" },
	{ method: "POST", path: "/password/redeem-reset" },
	{ method: "POST", path: "/password/redeem-reset-with-recovery-code" },
	{ method: "POST", path: "/email/request-verification" },
	{ method: "POST", path: "/email/redeem-verification" },
	{ method: "POST", path: "/email/request-change" },
	{ method: "POST", path: "/email/redeem-change" },
	{ method: "GET", path: "/username/available" },
	{ method: "POST", path: "/username/change" },
	{ method: "POST", path: "/factor/totp/enroll/start" },
	{ method: "POST", path: "/factor/totp/enroll/finish" },
	{ method: "POST", path: "/factor/totp/verify" },
	{ method: "POST", path: "/factor/totp/remove" },
	{ method: "POST", path: "/factor/webauthn/register/start" },
	{ method: "POST", path: "/factor/webauthn/register/finish" },
	{ method: "POST", path: "/factor/webauthn/authenticate/start" },
	{ method: "POST", path: "/factor/webauthn/authenticate/finish" },
	{ method: "GET", path: "/factor/webauthn/list" },
	{ method: "POST", path: "/factor/webauthn/rename" },
	{ method: "POST", path: "/factor/webauthn/remove" },
	{ method: "POST", path: "/factor/recovery/generate" },
	{ method: "POST", path: "/factor/recovery/verify" },
	{ method: "GET", path: "/factor/recovery/remaining" },
	{ method: "GET", path: "/identity/list" },
	{ method: "POST", path: "/identity/link/start" },
	{ method: "POST", path: "/identity/unlink" },
	{ method: "GET", path: "/pending" },
	{ method: "POST", path: "/pending/cancel" },
	{ method: "POST", path: "/passkey-recovery/request" },
	{ method: "POST", path: "/passkey-recovery/start" },
	{ method: "POST", path: "/passkey-recovery/finish" },
	{ method: "GET", path: "/passkey-recovery" },
	{ method: "POST", path: "/passkey-recovery/cancel" },
	{ method: "GET", path: "/proof-of-work/challenge" },
];

export function everyRowDeclaredByD3(): readonly DeclaredRow[] {
	return DECLARED_ROWS;
}

export interface ServedConfiguration {
	readonly mode: IdentityMode;
	readonly webauthn: boolean;
	/** whether `webauthn.recovery` is configured, which D.3 says adds the five recovery rows */
	readonly passkeyRecovery?: boolean;
	/** whether `rateLimit.proofOfWork` is configured, which D.3 says adds the challenge row in every mode */
	readonly proofOfWork?: boolean;
}

/** The nine rows D.3 names as the ones an unconfigured `webauthn` removes. */
function isAWebAuthnRow(path: string): boolean {
	return path.startsWith("/factor/webauthn/") || path.startsWith("/sign-in/passkey/");
}

/** The five rows `webauthn.recovery` adds in the two modes with an address (3.18, E-3761). */
function isARecoveryRow(path: string): boolean {
	return path.startsWith("/passkey-recovery");
}

/** The one row `rateLimit.proofOfWork` adds in every mode (3.9, E-3670). */
function isTheChallengeRow(path: string): boolean {
	return path === "/proof-of-work/challenge";
}

/** What mode `username` additionally lacks: magic link, the mailed reset, and every `/email/*` row. */
function needsAnAddress(path: string): boolean {
	return (
		path.startsWith("/email/") ||
		path.startsWith("/sign-in/magic-link/") ||
		path === "/password/request-reset" ||
		path === "/password/redeem-reset"
	);
}

/**
 * The filter D.3's closing paragraph states: 47 rows in `username_email`, 45 in `email` without
 * the two `/username/*` rows, 39 in `username` without the eight an address reaches, and nine
 * fewer wherever `webauthn` is unconfigured; `webauthn.recovery` adds five in the two modes with
 * an address, and `rateLimit.proofOfWork` one in every mode.
 */
export function rowsServedUnder(configuration: ServedConfiguration): readonly DeclaredRow[] {
	return everyRowDeclaredByD3().filter(({ path }) => {
		if (isTheChallengeRow(path) && configuration.proofOfWork !== true) {
			return false;
		}
		if (
			isARecoveryRow(path) &&
			(configuration.passkeyRecovery !== true ||
				!configuration.webauthn ||
				configuration.mode === "username")
		) {
			return false;
		}
		if (!configuration.webauthn && isAWebAuthnRow(path)) {
			return false;
		}
		if (configuration.mode === "email" && path.startsWith("/username/")) {
			return false;
		}
		return !(configuration.mode === "username" && needsAnAddress(path));
	});
}

export function addressOf(row: { method: string; path: string }): string {
	return `${row.method} ${row.path}`;
}
