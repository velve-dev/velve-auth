import type { Driver } from "../db/driver.js";
import { qualifiedTableName } from "../db/identifier.js";

interface TokenBucketStoreOptions {
	readonly driver: Driver;
	readonly schema: string;
}

interface TokenBucketDraw {
	readonly bucketKey: string;
	readonly capacity: number;
	readonly refillPerSecond: number;
	readonly lifetimeInSeconds: number;
	readonly observedAt: Date;
}

interface TokenBucketReturn {
	readonly bucketKey: string;
	readonly capacity: number;
}

interface TokenBucketStore {
	draw(input: TokenBucketDraw): Promise<number>;
	/** draws a bucket only while its row stands, and leaves its expiry where it was */
	drawIfStanding(input: TokenBucketDraw): Promise<number | null>;
	giveBack(input: TokenBucketReturn): Promise<void>;
}

export class RateBucketUnwritten extends Error {
	readonly code = "rate_bucket_unwritten";

	constructor() {
		super("The token bucket statement returned no row.");
		this.name = "RateBucketUnwritten";
	}
}

//a bucket that reads as nothing must not read as a full one
function tokensOf(value: unknown): number {
	const tokens = Number(value);
	if (value === null || value === undefined || Number.isNaN(tokens)) {
		throw new RateBucketUnwritten();
	}
	return tokens;
}

//a refused draw stores its level less one, so it reads below zero and takes no token (E-3857)
//every parameter carries the type of the column or interval it meets, so no fraction is cast to an integer (E-3992)
export function createTokenBucketStore(options: TokenBucketStoreOptions): TokenBucketStore {
	const table = qualifiedTableName(options.schema, "rate_bucket");
	const storedLevel = `CASE WHEN ${table}.tokens < 0 THEN ${table}.tokens + 1 ELSE ${table}.tokens END`;

	const drawStatement = `INSERT INTO ${table} (bucket_key, tokens, updated_at, expires_at)
/* no owner predicate: S-RATE-7 — a rate bucket is keyed by a digest and has no owner column */
VALUES ($1, $2::real - 1, $5::timestamptz, $5::timestamptz + make_interval(secs => $3::double precision))
ON CONFLICT (bucket_key) DO UPDATE
SET tokens = LEAST($2::real, GREATEST(0, ${storedLevel}
      + GREATEST(0, EXTRACT(EPOCH FROM $5::timestamptz - ${table}.updated_at)) * $4::double precision)) - 1,
    updated_at = $5::timestamptz,
    expires_at = $5::timestamptz + make_interval(secs => $3::double precision)
RETURNING tokens`;

	//a bucket named under a pepper before a rotation counts until it runs out and is never kept alive (E-3993)
	const drawStandingStatement = `UPDATE ${table}
/* no owner predicate: S-RATE-7 — a rate bucket is keyed by a digest and has no owner column */
SET tokens = LEAST($2::real, GREATEST(0, ${storedLevel}
      + GREATEST(0, EXTRACT(EPOCH FROM $4::timestamptz - ${table}.updated_at)) * $3::double precision)) - 1,
    updated_at = $4::timestamptz
WHERE bucket_key = $1 AND expires_at > $4::timestamptz
RETURNING tokens`;

	const giveBackStatement = `UPDATE ${table}
/* no owner predicate: S-RATE-7 — a rate bucket is keyed by a digest and has no owner column */
SET tokens = LEAST($2::real, ${storedLevel} + 1)
WHERE bucket_key = $1`;

	return {
		async draw(input) {
			const [row] = await options.driver.query<{ tokens: unknown }>(drawStatement, [
				input.bucketKey,
				input.capacity,
				input.lifetimeInSeconds,
				input.refillPerSecond,
				input.observedAt.toISOString(),
			]);
			if (row === undefined) {
				throw new RateBucketUnwritten();
			}
			return tokensOf(row.tokens);
		},

		async drawIfStanding(input) {
			const [row] = await options.driver.query<{ tokens: unknown }>(drawStandingStatement, [
				input.bucketKey,
				input.capacity,
				input.refillPerSecond,
				input.observedAt.toISOString(),
			]);
			return row === undefined ? null : tokensOf(row.tokens);
		},

		async giveBack(input) {
			await options.driver.query(giveBackStatement, [input.bucketKey, input.capacity]);
		},
	};
}
