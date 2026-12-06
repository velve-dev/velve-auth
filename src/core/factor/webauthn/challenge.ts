import type { Actor, ConsumedRecoveryChallenge } from "../../db/actor.js";
import type { Driver } from "../../db/driver.js";
import { toEntityId } from "../../db/entity-id.js";
import { qualifiedTableName } from "../../db/identifier.js";
import { decodeBase64Url } from "../../keys/base64url.js";
import type { KeyProvider } from "../../keys/provider.js";
import {
	bindToken,
	checkTokenBinding,
	reportRefusedTokenRow,
	type TokenBinding,
	type TokenBindingOccasion,
	type TokenBindingRefusalReport,
} from "../../token/binding.js";
import {
	createSecretToken,
	hashSecretToken,
	type SecretToken,
	toSecretToken,
} from "../../token/index.js";

export const WEBAUTHN_CHALLENGE_PURPOSES = ["register", "authenticate", "recover"] as const;

export type WebAuthnChallengePurpose = (typeof WEBAUTHN_CHALLENGE_PURPOSES)[number];

//a challenge lives five minutes and no configuration widens it (S-REPLAY-5)
export const WEBAUTHN_CHALLENGE_LIFETIME_SECONDS = 5 * 60;

export interface IssuedWebAuthnChallenge {
	readonly challengeToken: SecretToken;
	readonly challengeBytes: Uint8Array<ArrayBuffer>;
}

export interface WebAuthnChallengeRequest {
	readonly purpose: WebAuthnChallengePurpose;
	readonly userId: string | null;
	/** the hash of the pending token a second-factor start was made with, absent on every other ceremony */
	readonly pendingSha256?: Uint8Array;
}

export interface WebAuthnChallengeConsumption {
	readonly purpose: WebAuthnChallengePurpose;
	readonly userId: string | null;
	readonly challengeToken: string;
	/** the hash of the pending token the finish presents, absent on every other ceremony */
	readonly pendingSha256?: Uint8Array;
}

export interface WebAuthnChallenges {
	issue(request: WebAuthnChallengeRequest): Promise<IssuedWebAuthnChallenge>;
	consume(attempt: WebAuthnChallengeConsumption): Promise<boolean>;
	//a recovery registration has no session and learns its account from the row it removes (E-3765)
	consumeNamingItsOwner(attempt: {
		readonly purpose: "recover";
		readonly challengeToken: string;
	}): Promise<ConsumedRecoveryChallenge | null>;
	//a cancelled recovery leaves no challenge a second start issued to finish later (E-3781)
	withdrawEveryChallengeOf(input: {
		readonly actor: Actor;
		readonly purpose: "recover";
	}): Promise<void>;
}

export interface WebAuthnChallengeRepositoryOptions {
	readonly driver: Driver;
	readonly schema: string;
	readonly keys: KeyProvider;
	readonly reportTokenBindingRefusal?: TokenBindingRefusalReport;
}

//the ceremony is bound so a challenge cannot be moved to the other purpose (S-INTEG-9)
function challengeBinding(
	challengeSha256: Uint8Array,
	purpose: WebAuthnChallengePurpose,
	userId: string | null,
	pendingSha256: Uint8Array | null,
): TokenBinding {
	return {
		purpose: "webauthn_challenge",
		ownerId: userId,
		tokenSha256: challengeSha256,
		content: { ceremony: purpose, pendingSha256 },
	};
}

//the token is the challenge so the returned value and the signed bytes cannot drift apart
function challengeBytesOf(challengeToken: SecretToken): Uint8Array<ArrayBuffer> {
	const bytes = decodeBase64Url(challengeToken);
	if (bytes === null) {
		throw new Error("a freshly minted secret token is not base64url");
	}
	return bytes;
}

interface ConsumedChallengeRow {
	readonly user_id: string | null;
	readonly pending_sha256: Uint8Array | null;
	readonly token_mac: Uint8Array;
	readonly token_mac_key_version: number;
}

//a refused challenge is reported under the ceremony it was presented in (E-3482)
function occasionOfCeremony(
	purpose: WebAuthnChallengePurpose,
	userId: string | null,
): TokenBindingOccasion {
	if (purpose === "register" || purpose === "recover") {
		return "change";
	}
	return userId === null ? "sign_in" : "factor_check";
}

export function createWebAuthnChallenges(
	options: WebAuthnChallengeRepositoryOptions,
): WebAuthnChallenges {
	const table = qualifiedTableName(options.schema, "webauthn_challenge");

	const issueStatement = `INSERT INTO ${table}
  (challenge_sha256, purpose, user_id, expires_at, token_mac, token_mac_key_version, pending_sha256)
VALUES ($1, $2, $3, now() + make_interval(secs => $4::double precision), $5, $6, $7)`;

	//a challenge minted for one ceremony cannot be spent in another (S-REPLAY-5)
	//a second-factor challenge is spent only by the pending sign-in that started it (E-3994)
	const consumeStatement = `DELETE FROM ${table}
WHERE challenge_sha256 = $1
  AND purpose = $2
  AND user_id IS NOT DISTINCT FROM $3::uuid
  AND pending_sha256 IS NOT DISTINCT FROM $4::bytea
  AND expires_at > now()
RETURNING user_id, pending_sha256, token_mac, token_mac_key_version`;

	const consumeNamingItsOwnerStatement = `DELETE FROM ${table}
/* no owner predicate: S-OWNER-2, the predicate is the secret itself */
WHERE challenge_sha256 = $1
  AND purpose = $2
  AND user_id IS NOT NULL
  AND expires_at > now()
RETURNING user_id, pending_sha256, token_mac, token_mac_key_version`;

	const withdrawStatement = `DELETE FROM ${table} WHERE user_id = $1 AND purpose = $2`;

	async function boundRow(
		challengeSha256: Uint8Array,
		purpose: WebAuthnChallengePurpose,
		row: ConsumedChallengeRow,
		occasion: TokenBindingOccasion,
	): Promise<boolean> {
		const verdict = await checkTokenBinding(
			options.keys,
			challengeBinding(challengeSha256, purpose, row.user_id, row.pending_sha256),
			{ tokenMac: row.token_mac, tokenMacKeyVersion: row.token_mac_key_version },
		);
		if (verdict !== "valid") {
			reportRefusedTokenRow(options.reportTokenBindingRefusal, {
				userId: row.user_id,
				occasion,
				verdict,
			});
		}
		return verdict === "valid";
	}

	return {
		async issue({ purpose, userId, pendingSha256 = null }) {
			//every secret is drawn from the one random module (S-RAND-4)
			const challengeToken = createSecretToken();
			const challengeSha256 = hashSecretToken(challengeToken);
			const mac = await bindToken(
				options.keys,
				challengeBinding(challengeSha256, purpose, userId, pendingSha256),
			);
			await options.driver.query(issueStatement, [
				challengeSha256,
				purpose,
				userId,
				WEBAUTHN_CHALLENGE_LIFETIME_SECONDS,
				mac.tokenMac,
				mac.tokenMacKeyVersion,
				pendingSha256,
			]);
			return { challengeToken, challengeBytes: challengeBytesOf(challengeToken) };
		},

		async consume({ challengeToken, purpose, userId, pendingSha256 = null }) {
			//the shape is unchecked so every rejection looks like no row (S-REPLAY-5)
			const challengeSha256 = hashSecretToken(toSecretToken(challengeToken));
			//a consumption whose miss is read as an unknown challenge runs at read committed (E-3486)
			const [row] = await options.driver.transaction((tx) =>
				tx.query<ConsumedChallengeRow>(consumeStatement, [
					challengeSha256,
					purpose,
					userId,
					pendingSha256,
				]),
			);
			if (row === undefined) {
				return false;
			}
			return boundRow(challengeSha256, purpose, row, occasionOfCeremony(purpose, userId));
		},

		async consumeNamingItsOwner({ purpose, challengeToken }) {
			const challengeSha256 = hashSecretToken(toSecretToken(challengeToken));
			const [row] = await options.driver.transaction((tx) =>
				tx.query<ConsumedChallengeRow>(consumeNamingItsOwnerStatement, [challengeSha256, purpose]),
			);
			if (row === undefined || row.user_id === null) {
				return null;
			}
			if (
				!(await boundRow(challengeSha256, purpose, row, occasionOfCeremony(purpose, row.user_id)))
			) {
				return null;
			}
			return { userId: toEntityId<"user">(row.user_id) } as ConsumedRecoveryChallenge;
		},

		async withdrawEveryChallengeOf({ actor, purpose }) {
			await options.driver.query(withdrawStatement, [actor, purpose]);
		},
	};
}
