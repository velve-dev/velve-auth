import type { Driver } from "../db/driver.js";
import type { SecurityStateRead } from "../security-state/read.js";
import type { SealTarget } from "../security-state/sealing.js";

/** what a write that changes a way in checks under the account lock first, built by the route that resolved the caller's session */
export type AdditionGuard = (transaction: Driver, read: SecurityStateRead) => Promise<void>;

/** a change of the account's ways in asked for in a session, which ends every session and replaces the caller's in its own sealing transaction */
export interface FactorChange {
	/** refuses under the account lock, before the change writes, what the calling session may not change */
	readonly guard: AdditionGuard;
	/** the id the caller's replacement is issued under, which a password written by the change names */
	readonly replacementSessionId: string;
	/** records that the change checked a credential the account held, written at that time, which restarts freshness only where it predates the caller's sign-in */
	checkedACredentialWrittenAt(writtenAt: Date | null): void;
	/** announces and deletes every session of the account once the change refuses nothing any more */
	endEverySession(transaction: Driver): Promise<void>;
	/** issues the caller's replacement under the seal the change wrote */
	replaceTheCaller(transaction: Driver, sealed: SealTarget): Promise<void>;
}
