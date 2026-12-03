import {
	type SealingMode,
	sealRowPresenceOf,
	sealRowPresentFor,
	unboundReadingOf,
} from "../auth/security-state.js";
import type { Actor } from "../db/actor.js";
import type { Driver } from "../db/driver.js";
import { qualifiedTableName } from "../db/identifier.js";
import {
	decryptBound,
	type EnvelopeBinding,
	type EnvelopeRewrite,
	encryptBound,
	rebindEnvelope,
	type UnboundEnvelopeReading,
} from "../keys/envelope-binding.js";
import type { EncryptionKeyPurpose, KeyProvider } from "../keys/index.js";
import { CredentialWriteError } from "./errors.js";
import { type PasswordScheme, schemeOfStoredHash } from "./scheme.js";
import { credentialReachesDerivation } from "./verify-switch.js";

export const PASSWORD_ENC_PURPOSE: EncryptionKeyPurpose = "password-enc";
export const PASSWORD_CREDENTIAL_SCHEMA = "velve";
export const PASSWORD_CREDENTIAL_TABLE = "password_credential";

const utf8 = new TextEncoder();

export interface PasswordCredentialRow {
	readonly userId: string;
	//the column holds the encrypted PHC string and never the string itself (S-REST-5)
	readonly phc: Uint8Array<ArrayBuffer>;
	readonly keyVersion: number;
	//the scheme stays cleartext for a PHC estate to be surveyed without a key
	readonly scheme: PasswordScheme;
	/** whether the PHC string may still be in the unbound form, decided with the row it was read in */
	readonly unbound: UnboundEnvelopeReading;
}

export interface SealedPhc {
	readonly keyVersion: number;
	readonly ciphertext: Uint8Array<ArrayBuffer>;
}

//the owner names the row as the table holds one row per account and no id of its own (S-INTEG-1)
function phcBindingOf(userId: string): EnvelopeBinding {
	return { column: "password_credential.phc", owner: userId, row: userId };
}

//this is the only place a PHC string becomes a credential column value (E-3631)
export function sealPhc(keys: KeyProvider, userId: string, phc: string): Promise<SealedPhc> {
	return encryptBound(keys, phcBindingOf(userId), utf8.encode(phc));
}

export async function openPhc(keys: KeyProvider, row: PasswordCredentialRow): Promise<string> {
	return new TextDecoder().decode(
		await decryptBound(
			keys,
			phcBindingOf(row.userId),
			{ keyVersion: row.keyVersion, ciphertext: row.phc },
			row.unbound,
		),
	);
}

interface PasswordCredentialWrite {
	phc: string;
	scheme: PasswordScheme;
	//setBySessionId is never defaulted or a later first confirmation drops the password (E-626)
	setBySessionId: string | null;
}

export interface PasswordCredentialRepository {
	//a sign-in has no proof yet as the row read here is what the proof is made from (E-2423)
	findByUserId(userId: string): Promise<PasswordCredentialRow | null>;
	findOwnedBy(input: { readonly actor: Actor }): Promise<PasswordCredentialRow | null>;
	/** when the password the account holds now was written, or null for an account without one (E-3959) */
	writtenAtOwnedBy(input: { readonly actor: Actor }): Promise<Date | null>;
	write(input: { actor: Actor } & PasswordCredentialWrite): Promise<SealedPhc>;
	//the account row was inserted by the same transaction so no other caller can own it (E-2428)
	writeForCreatedAccount(input: { userId: string } & PasswordCredentialWrite): Promise<SealedPhc>;
	//the rewrite opens and re-encrypts the same string and never derives a new one (S-INTEG-8)
	rebindOwnedBy(input: {
		readonly actor: Actor;
		readonly read: SealedPhc;
		readonly unbound: UnboundEnvelopeReading;
	}): Promise<EnvelopeRewrite<SealedPhc>>;
	replaceIfUnchanged(input: {
		userId: string;
		previous: Uint8Array<ArrayBuffer>;
		phc: string;
		scheme: PasswordScheme;
	}): Promise<SealedPhc | null>;
}

interface RawRow {
	readonly user_id: string;
	readonly phc: Uint8Array<ArrayBuffer>;
	readonly key_version: number;
	readonly scheme: PasswordScheme;
	readonly sealed: boolean;
}

export interface PasswordCredentialRepositoryOptions {
	readonly driver: Driver;
	readonly keys: KeyProvider;
	readonly schema?: string;
	readonly memoryCeilingKiB: number;
	/** the sealing mode a PHC string in the unbound form is read under, `"required"` when absent */
	readonly sealing?: SealingMode;
}

function assertSchemeMatchesCredential(phc: string, scheme: PasswordScheme): void {
	if (schemeOfStoredHash(phc) !== scheme) {
		throw new CredentialWriteError("scheme_does_not_match_credential");
	}
}

//a credential every sign-in would refuse is never stored (E-2616)
function assertCredentialIsVerifiable(
	phc: string,
	scheme: PasswordScheme,
	memoryCeilingKiB: number,
): void {
	assertSchemeMatchesCredential(phc, scheme);
	if (!credentialReachesDerivation(scheme, phc, memoryCeilingKiB)) {
		throw new CredentialWriteError("credential_not_verifiable");
	}
}

export function createPasswordCredentialRepository(
	options: PasswordCredentialRepositoryOptions,
): PasswordCredentialRepository {
	const schema = options.schema ?? PASSWORD_CREDENTIAL_SCHEMA;
	const table = qualifiedTableName(schema, PASSWORD_CREDENTIAL_TABLE);
	const { memoryCeilingKiB } = options;
	const sealing = options.sealing ?? "required";

	//the seal row is read in the statement that reads the envelope (E-3121)
	const findStatement = `SELECT credential.user_id, credential.phc, credential.key_version, credential.scheme,
${sealRowPresentFor(schema, "credential.user_id")} AS sealed
FROM ${table} credential WHERE credential.user_id = $1`;

	//a write and a rehash both move the time so it is when the current password was written (E-3959)
	const writtenAtStatement = `SELECT updated_at FROM ${table} WHERE user_id = $1`;

	async function findOne(ownerId: string): Promise<PasswordCredentialRow | null> {
		const [row] = await options.driver.query<RawRow>(findStatement, [ownerId]);

		return row === undefined
			? null
			: {
					userId: row.user_id,
					phc: row.phc,
					keyVersion: row.key_version,
					scheme: row.scheme,
					unbound: unboundReadingOf(sealing, sealRowPresenceOf(row.sealed)),
				};
	}

	async function sealedRow(
		ownerId: string,
		{ phc, scheme, setBySessionId }: PasswordCredentialWrite,
	): Promise<{ readonly parameters: unknown[]; readonly stored: SealedPhc }> {
		assertCredentialIsVerifiable(phc, scheme, memoryCeilingKiB);
		const sealed = await sealPhc(options.keys, ownerId, phc);
		return {
			parameters: [ownerId, sealed.ciphertext, sealed.keyVersion, scheme, setBySessionId],
			stored: sealed,
		};
	}

	//a false conflict predicate writes nothing and must not be reported as stored (E-185)
	function assertWritten(written: readonly unknown[]): void {
		if (written.length !== 1) {
			throw new CredentialWriteError("credential_not_written");
		}
	}

	async function writeOwnedBy(
		ownerId: string,
		credential: PasswordCredentialWrite,
	): Promise<SealedPhc> {
		const row = await sealedRow(ownerId, credential);
		//the conflict is on the owner column and the predicate says so explicitly (S-OWNER-2)
		const written = await options.driver.query(
			`INSERT INTO ${table} AS credential (user_id, phc, key_version, scheme, set_by_session_id)
			 VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (user_id) DO UPDATE
			 SET phc = EXCLUDED.phc, key_version = EXCLUDED.key_version,
			     scheme = EXCLUDED.scheme, set_by_session_id = EXCLUDED.set_by_session_id,
			     updated_at = now()
			 WHERE credential.user_id = $1
			 RETURNING user_id`,
			row.parameters,
		);
		assertWritten(written);
		return row.stored;
	}

	//without a proof only a first credential may be written so an existing one is a key violation (E-2428)
	async function insertFirst(
		ownerId: string,
		credential: PasswordCredentialWrite,
	): Promise<SealedPhc> {
		const row = await sealedRow(ownerId, credential);
		const written = await options.driver.query(
			`INSERT INTO ${table} (user_id, phc, key_version, scheme, set_by_session_id)
			 VALUES ($1, $2, $3, $4, $5)
			 RETURNING user_id`,
			row.parameters,
		);
		assertWritten(written);
		return row.stored;
	}

	return {
		findByUserId: findOne,

		findOwnedBy: ({ actor }) => findOne(actor),

		async writtenAtOwnedBy({ actor }) {
			const [row] = await options.driver.query<{ updated_at: Date }>(writtenAtStatement, [actor]);
			return row === undefined ? null : new Date(row.updated_at);
		},

		write: ({ actor, ...credential }) => writeOwnedBy(actor, credential),

		writeForCreatedAccount: ({ userId, ...credential }) => insertFirst(userId, credential),

		async rebindOwnedBy({ actor, read, unbound }) {
			const rebound = await rebindEnvelope(options.keys, phcBindingOf(actor), read, unbound);
			if (rebound === null) {
				return { outcome: "current", stored: read };
			}
			const changed = await options.driver.query(
				`UPDATE ${table} SET phc = $2, key_version = $3
				 WHERE user_id = $1 AND phc = $4 AND key_version = $5
				 RETURNING user_id`,
				[actor, rebound.ciphertext, rebound.keyVersion, read.ciphertext, read.keyVersion],
			);
			return changed.length === 1 ? { outcome: "rebound", stored: rebound } : { outcome: "lost" };
		},

		//compare and swap keeps a rehash from overwriting a password changed meanwhile (E-11)
		async replaceIfUnchanged({ userId, previous, phc, scheme }) {
			assertCredentialIsVerifiable(phc, scheme, memoryCeilingKiB);
			const sealed = await sealPhc(options.keys, userId, phc);

			const changed = await options.driver.query(
				`UPDATE ${table}
				 SET phc = $2, scheme = $3, key_version = $4, updated_at = now()
				 WHERE user_id = $1 AND phc = $5
				 RETURNING user_id`,
				[userId, sealed.ciphertext, scheme, sealed.keyVersion, previous],
			);

			return changed.length === 1 ? sealed : null;
		},
	};
}
