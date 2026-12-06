import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { RateLimitScope } from "../src/core/http/rate-limit.js";
import { createRateLimiter } from "../src/core/limit/index.js";
import { dropSchema, openMigratedSchema } from "./db-fixtures.js";
import type { TestConnection } from "./db-postgres-connection.js";
import { movableClock } from "./limit-fixtures.js";
import { testKeyRing } from "./totp-fixtures.js";

//a rotation of the token pepper names every account bucket afresh, so it must not refill them all
const RULE = { capacity: 2, refillPerSecond: 0.001 };
const ROUTE = "test.signIn";
const ring = testKeyRing(2);
let connection: TestConnection;
let schema: string;
let accounts = 0;

beforeAll(async () => {
	({ connection, schema } = await openMigratedSchema("limit_pepper_rotation"));
}, 60_000);

afterAll(async () => {
	await dropSchema(connection, schema);
	await connection.close();
});

function limiterAt(version: number, available: readonly number[], clock = movableClock()) {
	return createRateLimiter({
		driver: connection,
		keys: ring.providerAt(version, available),
		schema,
		clock,
	});
}

function nextIdentifier(): string {
	accounts += 1;
	return `someone-${accounts}@example.com`;
}

function scopes(): readonly [string, RateLimitScope][] {
	return [
		["an account", { kind: "account", accountIdentifier: nextIdentifier() }],
		[
			"an account and network",
			{ kind: "account_and_address", accountIdentifier: nextIdentifier(), ipAddress: "192.0.2.1" },
		],
		[
			"a mail recipient",
			{ kind: "mail_recipient", address: nextIdentifier(), ipAddress: "192.0.2.1" },
		],
	];
}

describe("the account buckets across a token-pepper rotation", () => {
	it.each(scopes())("keep %s emptied before the rotation empty after it", async (_case, scope) => {
		const before = limiterAt(1, [1]);
		for (let draw = 0; draw < RULE.capacity; draw += 1) {
			expect((await before.consume({ routeName: ROUTE, rule: RULE, scope })).allowed).toBe(true);
		}

		const after = limiterAt(2, [1, 2]);

		expect((await after.consume({ routeName: ROUTE, rule: RULE, scope })).allowed).toBe(false);
	});

	it.each(scopes())(
		"let %s refill once the old bucket has run out its lifetime",
		async (_case, scope) => {
			const clock = movableClock();
			const before = limiterAt(1, [1], clock);
			for (let draw = 0; draw < RULE.capacity; draw += 1) {
				await before.consume({ routeName: ROUTE, rule: RULE, scope });
			}
			const later = movableClock(new Date(clock.now().getTime() + 2 * 86_400_000));

			const after = limiterAt(2, [1, 2], later);

			expect((await after.consume({ routeName: ROUTE, rule: RULE, scope })).allowed).toBe(true);
		},
	);

	it("draws no bucket under a previous version it does not hold", async () => {
		const [[, scope]] = scopes() as [[string, RateLimitScope]];
		const before = limiterAt(1, [1]);
		for (let draw = 0; draw < RULE.capacity; draw += 1) {
			await before.consume({ routeName: ROUTE, rule: RULE, scope });
		}

		const after = limiterAt(2, [2]);

		expect((await after.consume({ routeName: ROUTE, rule: RULE, scope })).allowed).toBe(true);
	});
});
