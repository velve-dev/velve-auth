import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { sweepExpiredRows } from "../src/core/auth/maintenance.js";
import type { Driver } from "../src/core/db/driver.js";
import { dropSchema, type MigratedSchema, openMigratedSchema } from "./db-fixtures.js";

const EXPIRED_RATE_BUCKETS = 20_000;
let migrated: MigratedSchema;

beforeAll(async () => {
	migrated = await openMigratedSchema("maintenance_sweep");
}, 60_000);

afterAll(async () => {
	await dropSchema(migrated.connection, migrated.schema);
	await migrated.connection.close();
});

async function insertRateBuckets(count: number, expiredFor: string): Promise<void> {
	await migrated.connection.query(
		`INSERT INTO ${migrated.schema}.rate_bucket (bucket_key, tokens, updated_at, expires_at)
		 SELECT 'account|signIn.password|' || $2::text || n, 0, now() - interval '1 day', now() - $2::interval
		 FROM generate_series(1, $1::int) AS n`,
		[count, expiredFor],
	);
}

describe("maintenance.sweep", () => {
	it("counts the rows it deletes in the database and carries at most one row per statement into the process", async () => {
		await insertRateBuckets(EXPIRED_RATE_BUCKETS, "2 hours");
		let largestResult = 0;
		const counting: Driver = {
			async query<T>(sql: string, params: unknown[]): Promise<T[]> {
				const rows = await migrated.connection.query<T>(sql, params);
				largestResult = Math.max(largestResult, rows.length);
				return rows;
			},
			transaction: (work) => migrated.connection.transaction(work),
		};

		const report = await sweepExpiredRows({ driver: counting, schema: migrated.schema });

		expect(report.deletedRowsByTable.rate_bucket).toBe(EXPIRED_RATE_BUCKETS);
		expect(largestResult).toBeLessThanOrEqual(1);
	}, 60_000);

	it("keeps a rate bucket for an hour past its expiry, so a database clock ahead of the application's does not refill it early", async () => {
		await insertRateBuckets(1, "1 minute");

		const report = await sweepExpiredRows({ driver: migrated.connection, schema: migrated.schema });

		expect(report.deletedRowsByTable.rate_bucket).toBe(0);
	});
});
