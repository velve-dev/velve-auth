import type { Actor } from "../db/actor.js";
import type { Driver } from "../db/driver.js";
import { qualifiedTableName } from "../db/identifier.js";
import type { SecondFactor } from "../factor/pending/repository.js";
import { ConcealedError } from "../http/error-map.js";
import type { PluginRuntime } from "../plugin/registry.js";
import { hooksOnTheTransaction } from "../plugin/registry.js";
import { announceEachRevocation } from "../plugin/revocation.js";
import type { SecurityStateRead } from "../security-state/read.js";
import {
	type SecurityStateRuntime,
	sealChange,
	secondFactorsOf,
} from "../security-state/runtime.js";
import {
	componentsAfter,
	type GenerationMoves,
	type SealTarget,
	type SealWritten,
} from "../security-state/sealing.js";
import { sessionRowsOn } from "../session/rows.js";
import type { IssuedSession, ObservedRequest, SessionService } from "../session/service.js";
import type { SpentToken } from "../token/one-time-token.js";
import { ONE_TIME_TOKEN_PURPOSES } from "../token/purpose.js";
import { movesOfSpentToken, refuseATokenWrittenBack } from "./artefact.js";
import { createPasswordProvenance } from "./credential.js";
import type { ConfirmingSession } from "./environment.js";

/** what the write of a confirmation under the account lock did */
interface ConfirmationWrite {
	readonly wasTheFirstConfirmation: boolean;
	readonly passwordCredentialDeleted: boolean;
	/** the identities a first confirmation removed as they did not prove the address, by id */
	readonly removedIdentityIds: readonly string[];
}

interface ConfirmationOutcome extends ConfirmationWrite {
	/** the version and epoch the confirmation sealed, which a session it leads to is bound to */
	readonly sealed: SealTarget;
	/** the second factors the account holds once the confirmation is written */
	readonly secondFactors: readonly SecondFactor[];
	/** the seal written in the caller's transaction, which the caller records once that commits */
	readonly toRecord: SealWritten<unknown>;
	/** the session that replaced the one a first confirmation was redeemed in, where one was asked for */
	readonly replacing: IssuedSession | null;
}

interface AddressConfirmation {
	readonly transaction: Driver;
	readonly schema: string;
	readonly pluginRuntime: PluginRuntime;
	readonly sessions: SessionService;
	readonly actor: Actor;
	readonly confirmingSession: ConfirmingSession | null;
	readonly newEmail: string | null;
	/** the providers whose verified address the operator takes as proof of the mailbox */
	readonly trustedProviders: readonly string[];
	readonly securityState: SecurityStateRuntime;
	/** the token whose redemption confirms the address, which moves the account's token generation */
	readonly spent: SpentToken;
	/** the request a fresh session replaces the confirming session for, absent where the caller signs in itself */
	readonly replacesTheConfirmingSession?: {
		readonly presentedToken: string | null;
		readonly observed: ObservedRequest;
	};
}

/** what a confirmation writes with, for a path that proves the mailbox inside a sealed change of its own */
type ConfirmationUnderTheLock = Pick<
	AddressConfirmation,
	"transaction" | "schema" | "actor" | "newEmail" | "trustedProviders"
>;

function markFirstConfirmationStatement(schema: string): string {
	//two concurrent redemptions must not both find the address unconfirmed (S-LINK-4)
	return `UPDATE ${qualifiedTableName(schema, "user")}
/* no owner predicate: S-OWNER-2, velve.user is the owned row and id is its owner column */
SET email_verified_at = now(), updated_at = now()
WHERE id = $1 AND email_verified_at IS NULL
RETURNING id`;
}

function moveAddressStatement(schema: string): string {
	const users = qualifiedTableName(schema, "user");
	//a taken address must leave the same trace as an invented token (S-ENUM-5)
	return `UPDATE ${users} AS owned
/* no owner predicate: S-OWNER-2, velve.user is the owned row and id is its owner column */
SET email = $2, email_verified_at = now(), updated_at = now()
WHERE owned.id = $1
  AND NOT EXISTS (SELECT 1 FROM ${users} other WHERE other.email = $2 AND other.id <> owned.id)
RETURNING owned.id`;
}

const UNIQUE_VIOLATION = "23505";

//an address another change took after the check must answer as a taken one does (S-ENUM-5)
function refuseAnAddressTakenMeanwhile(cause: unknown): never {
	const fields = typeof cause === "object" && cause !== null ? cause : {};
	const { code, sqlState } = fields as { readonly code?: unknown; readonly sqlState?: unknown };
	if (code === UNIQUE_VIOLATION || sqlState === UNIQUE_VIOLATION) {
		throw new ConcealedError("email_taken_on_change");
	}
	throw cause;
}

//a session of another account counts as one the password was not set in (S-LINK-4)
function sessionIdOnTheAccount(session: ConfirmingSession | null, actor: Actor): string | null {
	return session !== null && session.userId === actor ? session.sessionId : null;
}

/** the components a confirmation replaced, which its caller seals together with its own */
export function changedByConfirmation(
	read: SecurityStateRead,
	email: string | null,
	written: ConfirmationWrite,
): Partial<SecurityStateRead> {
	const password = written.passwordCredentialDeleted ? null : read.password;
	if (!written.wasTheFirstConfirmation) {
		return { email, emailVerified: true, password };
	}
	return {
		email,
		emailVerified: true,
		password,
		totp: null,
		passkeys: [],
		recoveryCodes: [],
		passkeyRecovery: null,
		identities: read.identities.filter(
			(identity) => !written.removedIdentityIds.includes(identity.id),
		),
	};
}

/** the generations a link that proves the mailbox moves, which on a first confirmation are every link and pending sign-in */
export function movesOfAMailboxProof(
	spent: SpentToken | null,
	read: SecurityStateRead,
): GenerationMoves {
	const own = spent === null ? {} : movesOfSpentToken(spent);
	//a link or a pending sign-in obtained before anybody proved the address dies with its first confirmation (S-LINK-4)
	return read.emailVerified
		? own
		: { ...own, retire: ONE_TIME_TOKEN_PURPOSES, retirePending: true };
}

//every session goes and a refusal rolls the redemption and the removed ways in back with it (E-2730)
async function endEverySession(input: AddressConfirmation, tx: Driver): Promise<void> {
	const sessionRows = sessionRowsOn(input.sessions, tx);
	if (input.pluginRuntime.listensTo("beforeSessionRevoke")) {
		await announceEachRevocation(
			input.pluginRuntime,
			{
				userId: input.actor,
				sessionIds: await sessionRows.listEverySessionIdOwnedBy({ actor: input.actor }),
				reason: "email_verified",
			},
			tx,
		);
	}
	await sessionRows.deleteEverySessionOwnedBy({ actor: input.actor });
}

//the deletion is unconditional as a guard would spare a pre-registered account (S-LINK-4)
export async function confirmAddress(input: AddressConfirmation): Promise<ConfirmationOutcome> {
	const sessionId = sessionIdOnTheAccount(input.confirmingSession, input.actor);
	const factors = input.confirmingSession?.factors ?? [];
	const replacement = sessionId === null ? undefined : input.replacesTheConfirmingSession;
	const outcome: { replacing: IssuedSession | null } = { replacing: null };
	//the first confirmation revokes every session and so draws a new epoch (S-INTEG-3)
	const sealed = await sealChange(
		input.securityState,
		input.actor,
		{
			epoch: (read) => (read.emailVerified ? "keep" : "raise"),
			moves: (read) => movesOfAMailboxProof(input.spent, read),
			write: async (tx, read) => {
				refuseATokenWrittenBack(input.securityState, input.actor, input.spent, read);
				//a refused session refuses the confirmation before anything is written (E-2796)
				if (!read.emailVerified && replacement !== undefined) {
					await hooksOnTheTransaction(input.pluginRuntime.hooks, tx).beforeSessionCreate({
						userId: input.actor,
						factors,
					});
				}
				const written = await confirmUnderTheLock({ ...input, transaction: tx }, sessionId);
				if (written.wasTheFirstConfirmation) {
					await endEverySession(input, tx);
				}
				return written;
			},
			after: (read, written) =>
				componentsAfter(read, changedByConfirmation(read, input.newEmail ?? read.email, written)),
			afterSeal: async (tx, next, written) => {
				if (!written.wasTheFirstConfirmation || replacement === undefined) {
					return;
				}
				outcome.replacing = await input.sessions.boundTo(tx).issueReplacingPresented({
					completes: "address_confirmation",
					authorisedBy: next,
					presentedToken: replacement.presentedToken,
					userId: input.actor,
					factors,
					observed: replacement.observed,
				});
			},
		},
		{
			driver: input.transaction,
			refusal: "broken_state_on_token_redemption",
			occasion: "token_redemption",
		},
	);
	return {
		...sealed.written,
		sealed: { version: sealed.version, sessionEpoch: sealed.sessionEpoch, ...sealed.generations },
		//the first confirmation leaves no second factor standing (S-LINK-4)
		secondFactors: sealed.written.wasTheFirstConfirmation ? [] : secondFactorsOf(sealed.read),
		toRecord: sealed,
		replacing: outcome.replacing,
	};
}

//an identity proves the address only where a trusted provider verified the address it now confirms (E-3949)
function deleteUnprovenIdentitiesStatement(schema: string): string {
	return `DELETE FROM ${qualifiedTableName(schema, "identity")}
WHERE user_id = $1
  AND NOT coalesce(provider IN (SELECT jsonb_array_elements_text($2::jsonb))
                   AND provider_email_verified
                   AND lower(provider_email) = (SELECT owner.email FROM ${qualifiedTableName(schema, "user")} owner
                                                WHERE owner.id = $1), false)
RETURNING id::text AS id`;
}

//every factor an unconfirmed account holds was added before anybody proved the address (S-LINK-4)
function deleteEveryFactorStatements(schema: string): readonly string[] {
	return [
		`DELETE FROM ${qualifiedTableName(schema, "totp_used_step")} WHERE user_id = $1`,
		`DELETE FROM ${qualifiedTableName(schema, "totp_credential")} WHERE user_id = $1`,
		`DELETE FROM ${qualifiedTableName(schema, "webauthn_credential")} WHERE user_id = $1`,
		`DELETE FROM ${qualifiedTableName(schema, "recovery_code")} WHERE user_id = $1`,
		`DELETE FROM ${qualifiedTableName(schema, "passkey_recovery")} WHERE user_id = $1`,
	];
}

async function deleteEveryOtherWayInNobodyProved(
	input: ConfirmationUnderTheLock,
): Promise<readonly string[]> {
	for (const statement of deleteEveryFactorStatements(input.schema)) {
		await input.transaction.query(statement, [input.actor]);
	}
	const removed = await input.transaction.query<{ id: string }>(
		deleteUnprovenIdentitiesStatement(input.schema),
		[input.actor, JSON.stringify(input.trustedProviders)],
	);
	return removed.map((row) => row.id);
}

//a path that proves the mailbox confirms through this write and never one of its own (S-LINK-4)
export async function confirmUnderTheLock(
	input: ConfirmationUnderTheLock,
	sessionId: string | null,
): Promise<ConfirmationWrite> {
	const marked = await input.transaction.query(markFirstConfirmationStatement(input.schema), [
		input.actor,
	]);
	const wasTheFirstConfirmation = marked.length === 1;

	if (input.newEmail !== null) {
		const moved = await input.transaction
			.query(moveAddressStatement(input.schema), [input.actor, input.newEmail])
			.catch(refuseAnAddressTakenMeanwhile);
		if (moved.length !== 1) {
			throw new ConcealedError("email_taken_on_change");
		}
	}

	if (!wasTheFirstConfirmation) {
		return { wasTheFirstConfirmation, passwordCredentialDeleted: false, removedIdentityIds: [] };
	}

	const passwordCredentialDeleted = await createPasswordProvenance({
		driver: input.transaction,
		schema: input.schema,
	}).deleteUnlessSetInSession({ actor: input.actor, sessionId });
	const removedIdentityIds = await deleteEveryOtherWayInNobodyProved(input);
	return { wasTheFirstConfirmation, passwordCredentialDeleted, removedIdentityIds };
}

/** marks the address confirmed where a path that proved the mailbox already removed every other way in */
export async function markTheAddressConfirmed(
	transaction: Driver,
	schema: string,
	actor: Actor,
): Promise<void> {
	await transaction.query(markFirstConfirmationStatement(schema), [actor]);
}
