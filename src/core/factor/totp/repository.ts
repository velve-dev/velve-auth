import {
	type SealRowPresence,
	sealRowPresenceOf,
	sealRowPresentFor,
} from "../../auth/security-state.js";
import type { Actor } from "../../db/actor.js";
import type { Driver } from "../../db/driver.js";
import { assertSchemaName, qualifiedTableName } from "../../db/identifier.js";
import { lockAccountRow } from "../../db/lock.js";
import type { PendingResolution } from "../pending/service.js";

export interface TotpRepositoryOptions {
	readonly driver: Driver;
	readonly schema: string;
}

export interface StoredTotpCredential {
	readonly secretEnc: Uint8Array<ArrayBuffer>;
	readonly keyVersion: number;
	readonly confirmedAt: Date | null;
	/** whether the owner had a seal row in the statement that read the secret */
	readonly sealRow: SealRowPresence;
}

export interface TotpCredentialInsert {
	readonly actor: Actor;
	readonly secretEnc: Uint8Array<ArrayBuffer>;
	readonly keyVersion: number;
}

interface TimeStep {
	readonly timeStep: number;
	readonly retentionSeconds: number;
}

export type TimeStepClaim = { readonly actor: Actor } & TimeStep;

type PendingTimeStepClaim = { readonly pending: PendingResolution } & TimeStep;

export interface TotpRepository {
	//false means a confirmed credential is in place and nothing was written
	putUnconfirmedCredential(input: TotpCredentialInsert): Promise<boolean>;
	findCredential(input: { actor: Actor }): Promise<StoredTotpCredential | null>;
	findCredentialOf(input: { userId: string }): Promise<StoredTotpCredential | null>;
	//the shipped enrolment check takes a user id so this answers a boolean and no secret (E-2435)
	isConfirmedFor(input: { userId: string }): Promise<boolean>;
	//only the secret the code was matched against may be confirmed
	confirmCredential(input: { actor: Actor; secretEnc: Uint8Array<ArrayBuffer> }): Promise<boolean>;
	/** removes the credential and answers when it was confirmed, or null where there was none */
	removeCredential(input: { actor: Actor }): Promise<{ readonly confirmedAt: Date | null } | null>;
	//only the ciphertext and key version the verified read returned may be replaced (S-INTEG-3)
	replaceSecretIfUnchanged(input: {
		actor: Actor;
		previous: { readonly ciphertext: Uint8Array<ArrayBuffer>; readonly keyVersion: number };
		secretEnc: Uint8Array<ArrayBuffer>;
		keyVersion: number;
	}): Promise<boolean>;
	claimTimeStep(input: TimeStepClaim): Promise<boolean>;
	//the pending row named the owner when its token hash resolved it (E-2424)
	claimTimeStepOfPending(input: PendingTimeStepClaim): Promise<boolean>;
}

interface CredentialRow {
	secret_enc: Uint8Array;
	key_version: number;
	confirmed_at: Date | null;
	sealed: boolean;
}

function readCredential(row: CredentialRow | undefined): StoredTotpCredential | null {
	if (row === undefined) {
		return null;
	}
	return {
		secretEnc: Uint8Array.from(row.secret_enc),
		keyVersion: row.key_version,
		confirmedAt: row.confirmed_at,
		sealRow: sealRowPresenceOf(row.sealed),
	};
}

export function createTotpRepository(options: TotpRepositoryOptions): TotpRepository {
	const schema = assertSchemaName(options.schema);
	const credentials = qualifiedTableName(schema, "totp_credential");
	const usedSteps = qualifiedTableName(schema, "totp_used_step");

	//an abandoned enrolment is residue so starting again overwrites it
	const putUnconfirmedStatement = `INSERT INTO ${credentials} (user_id, secret_enc, key_version, confirmed_at)
VALUES ($1, $2, $3, NULL)
ON CONFLICT (user_id) DO UPDATE
SET secret_enc = EXCLUDED.secret_enc, key_version = EXCLUDED.key_version, created_at = now()
WHERE ${credentials}.user_id = $1 AND ${credentials}.confirmed_at IS NULL
RETURNING user_id`;

	//the seal row is read in the statement that reads the secret (E-3121)
	const findStatement = `SELECT credential.secret_enc, credential.key_version, credential.confirmed_at,
${sealRowPresentFor(schema, "credential.user_id")} AS sealed
FROM ${credentials} credential WHERE credential.user_id = $1`;

	const isConfirmedStatement = `SELECT EXISTS (
	SELECT 1 FROM ${credentials} WHERE user_id = $1 AND confirmed_at IS NOT NULL
) AS confirmed`;

	const confirmStatement = `UPDATE ${credentials} SET confirmed_at = now()
WHERE user_id = $1 AND secret_enc = $2 AND confirmed_at IS NULL
RETURNING user_id`;

	const replaceSecretStatement = `UPDATE ${credentials} SET secret_enc = $3, key_version = $4
WHERE user_id = $1 AND secret_enc = $2 AND key_version = $5
RETURNING user_id`;

	const removeCredentialStatement = `DELETE FROM ${credentials} WHERE user_id = $1 RETURNING user_id, confirmed_at`;

	//a re-enrolment must not inherit the previous secret's replay ledger
	const removeUsedStepsStatement = `DELETE FROM ${usedSteps} WHERE user_id = $1`;

	//the primary key is the whole check so no driver error code is relied on (S-RACE-3)
	const claimStepStatement = `INSERT INTO ${usedSteps} (user_id, time_step, expires_at)
VALUES ($1, $2, now() + make_interval(secs => $3::double precision))
ON CONFLICT (user_id, time_step) DO NOTHING
RETURNING time_step`;

	async function claimStep(ownerId: string, step: TimeStep): Promise<boolean> {
		const rows = await options.driver.query(claimStepStatement, [
			ownerId,
			step.timeStep,
			step.retentionSeconds,
		]);
		return rows.length === 1;
	}

	return {
		async putUnconfirmedCredential({ actor, secretEnc, keyVersion }) {
			const written = await options.driver.query(putUnconfirmedStatement, [
				actor,
				secretEnc,
				keyVersion,
			]);
			return written.length === 1;
		},

		async findCredential({ actor }) {
			const [row] = await options.driver.query<CredentialRow>(findStatement, [actor]);
			return readCredential(row);
		},

		//the pending state is the ownership proof here so there is no actor to take
		async findCredentialOf({ userId }) {
			const [row] = await options.driver.query<CredentialRow>(findStatement, [userId]);
			return readCredential(row);
		},

		async confirmCredential({ actor, secretEnc }) {
			const rows = await options.driver.query(confirmStatement, [actor, secretEnc]);
			return rows.length === 1;
		},

		async replaceSecretIfUnchanged({ actor, previous, secretEnc, keyVersion }) {
			const rows = await options.driver.query(replaceSecretStatement, [
				actor,
				previous.ciphertext,
				secretEnc,
				keyVersion,
				previous.keyVersion,
			]);
			return rows.length === 1;
		},

		removeCredential({ actor }) {
			return options.driver.transaction(async (tx) => {
				//two user-owned tables are written so the account row is locked first
				await lockAccountRow(tx, schema, actor);
				const [removed] = await tx.query<{ confirmed_at: Date | null }>(removeCredentialStatement, [
					actor,
				]);
				await tx.query(removeUsedStepsStatement, [actor]);
				if (removed === undefined) {
					return null;
				}
				return {
					confirmedAt: removed.confirmed_at === null ? null : new Date(removed.confirmed_at),
				};
			});
		},

		claimTimeStep: ({ actor, timeStep, retentionSeconds }) =>
			claimStep(actor, { timeStep, retentionSeconds }),

		claimTimeStepOfPending: ({ pending, timeStep, retentionSeconds }) =>
			claimStep(pending.userId, { timeStep, retentionSeconds }),

		async isConfirmedFor({ userId }) {
			const [row] = await options.driver.query<{ confirmed: boolean }>(isConfirmedStatement, [
				userId,
			]);
			return row?.confirmed === true;
		},
	};
}
