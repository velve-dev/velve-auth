import type { Driver } from "../db/driver.js";
import { qualifiedTableName } from "../db/identifier.js";

export interface SweepReport {
	readonly deletedRowsByTable: Readonly<Record<string, number>>;
}

//every table with a sweep index must be listed here with its deadline column
const SWEPT_TABLES: readonly (readonly [table: string, deadlineColumn: string])[] = [
	["session", "absolute_expires_at"],
	["one_time_token", "expires_at"],
	["pending_authentication", "expires_at"],
	["totp_used_step", "expires_at"],
	["webauthn_challenge", "expires_at"],
	["oauth_flow", "expires_at"],
	["rate_bucket", "expires_at"],
	["proof_of_work_spent", "expires_at"],
];

//a bucket's expiry comes from the application clock and the sweep reads the database's, so a drift must not refill it early (E-3971)
function graceOf(table: string): string {
	return table === "rate_bucket" ? " - interval '1 hour'" : "";
}

function sweepStatements(schema: string): readonly string[] {
	//the database counts what it deleted, so no table an anonymous caller grows comes back row by row (E-3970)
	return SWEPT_TABLES.map(
		([table, deadlineColumn]) =>
			`WITH swept AS (
	DELETE FROM ${qualifiedTableName(schema, table)} /* no owner predicate: S-OWNER-2, a deadline is not an owner */
	WHERE ${deadlineColumn} <= now()${graceOf(table)} RETURNING 1
)
SELECT count(*)::int AS swept FROM swept`,
	);
}

export async function sweepExpiredRows(input: {
	readonly driver: Driver;
	readonly schema: string;
}): Promise<SweepReport> {
	const deletedRowsByTable: Record<string, number> = {};
	const statements = sweepStatements(input.schema);
	for (const [index, [table]] of SWEPT_TABLES.entries()) {
		const statement = statements[index];
		if (statement === undefined) {
			continue;
		}
		const [row] = await input.driver.query<{ swept: number }>(statement, []);
		deletedRowsByTable[table] = Number(row?.swept ?? 0);
	}
	return { deletedRowsByTable };
}
