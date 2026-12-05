import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createProofOfWork } from "../src/core/pow/gate.js";
import { dropSchema, openMigratedSchema } from "./db-fixtures.js";
import type { TestConnection } from "./db-postgres-connection.js";
import { type MovableClock, movableClock } from "./limit-fixtures.js";
import { testKeyRing } from "./totp-fixtures.js";

//a rotation of the token pepper names every account failure counter afresh, so it must not empty them all
const THRESHOLD = 3;
const ROUTE = "signIn.password";
const ring = testKeyRing(2);
let connection: TestConnection;
let schema: string;
let accounts = 0;
let networks = 0;

beforeAll(async () => {
	({ connection, schema } = await openMigratedSchema("pow_failures_pepper_rotation"));
}, 60_000);

afterAll(async () => {
	await dropSchema(connection, schema);
	await connection.close();
});

function gateAt(version: number, available: readonly number[], clock: MovableClock) {
	return createProofOfWork({
		config: { difficulty: () => 1, signInFailuresBeforeProof: () => THRESHOLD },
		driver: connection,
		schema,
		keys: ring.providerAt(version, available),
		clock,
	});
}

function nextAccount(): string {
	accounts += 1;
	return `someone-${accounts}@example.com`;
}

//each scope comes from a network of its own, so only the account counter can decide
function fromAFreshNetwork(accountIdentifier: string) {
	networks += 1;
	return { accountIdentifier, ipAddress: `198.51.100.${networks}` };
}

describe("the account failure counter across a token-pepper rotation", () => {
	it("still asks for a proof of an account that reached the threshold before the rotation", async () => {
		const clock = movableClock();
		const account = nextAccount();
		const before = gateAt(1, [1], clock);
		for (let failure = 0; failure < THRESHOLD; failure += 1) {
			await before.recordFailure(ROUTE, fromAFreshNetwork(account));
		}

		const after = gateAt(2, [1, 2], clock);

		expect(await after.isRequiredAfterFailures(ROUTE, fromAFreshNetwork(account))).toBe(true);
	});

	it("adds a failure after the rotation to those counted before it", async () => {
		const clock = movableClock();
		const account = nextAccount();
		const before = gateAt(1, [1], clock);
		for (let failure = 0; failure < THRESHOLD - 1; failure += 1) {
			await before.recordFailure(ROUTE, fromAFreshNetwork(account));
		}
		const after = gateAt(2, [1, 2], clock);
		expect(await after.isRequiredAfterFailures(ROUTE, fromAFreshNetwork(account))).toBe(false);

		await after.recordFailure(ROUTE, fromAFreshNetwork(account));

		expect(await after.isRequiredAfterFailures(ROUTE, fromAFreshNetwork(account))).toBe(true);
	});

	it("reads no counter under a previous version the provider does not hold", async () => {
		const clock = movableClock();
		const account = nextAccount();
		const before = gateAt(1, [1], clock);
		for (let failure = 0; failure < THRESHOLD; failure += 1) {
			await before.recordFailure(ROUTE, fromAFreshNetwork(account));
		}

		const after = gateAt(2, [2], clock);

		expect(await after.isRequiredAfterFailures(ROUTE, fromAFreshNetwork(account))).toBe(false);
	});

	it("forgets the counter of the previous version as it decays", async () => {
		const clock = movableClock();
		const account = nextAccount();
		const before = gateAt(1, [1], clock);
		for (let failure = 0; failure < THRESHOLD; failure += 1) {
			await before.recordFailure(ROUTE, fromAFreshNetwork(account));
		}
		clock.advanceBySeconds(THRESHOLD * 3600);

		const after = gateAt(2, [1, 2], clock);

		expect(await after.isRequiredAfterFailures(ROUTE, fromAFreshNetwork(account))).toBe(false);
	});
});
