import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { RateLimitScope } from "../src/core/http/rate-limit.js";
import { createRateLimiter } from "../src/core/limit/index.js";
import { dropSchema, openMigratedSchema } from "./db-fixtures.js";
import type { TestConnection } from "./db-postgres-connection.js";
import { movableClock } from "./limit-fixtures.js";
import { testKeyRing } from "./totp-fixtures.js";

//a rule an application configures with a fraction must draw as a whole one does (E-3992)
const RULE = { capacity: 2.5, refillPerSecond: 0.25 };
const ring = testKeyRing(2);
let connection: TestConnection;
let schema: string;

beforeAll(async () => {
	({ connection, schema } = await openMigratedSchema("limit_fractional_rule"));
}, 60_000);

afterAll(async () => {
	await dropSchema(connection, schema);
	await connection.close();
});

describe("a bucket rule with a fractional capacity and refill", () => {
	it.each([
		["an address", { kind: "ip_address", ipAddress: "192.0.2.10" }],
		["an account", { kind: "account", accountIdentifier: "fraction@example.com" }],
	] as const)("draws %s until the fraction left is below one token", async (_case, scope) => {
		const clock = movableClock();
		const before = createRateLimiter({
			driver: connection,
			keys: ring.providerAt(1, [1]),
			schema,
			clock,
		});
		const after = createRateLimiter({
			driver: connection,
			keys: ring.providerAt(2, [1, 2]),
			schema,
			clock,
		});
		const draw = async (limiter: typeof before) =>
			(
				await limiter.consume({
					routeName: "test.fraction",
					rule: RULE,
					scope: scope as RateLimitScope,
				})
			).allowed;

		expect([await draw(before), await draw(after), await draw(after)]).toStrictEqual([
			true,
			true,
			false,
		]);
	});
});
