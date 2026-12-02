import { Buffer } from "node:buffer";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PendingAuthenticationService } from "../src/core/factor/pending/index.js";
import {
	createRecoveryCodeService,
	createRecoveryCodeSet,
	DEFAULT_RECOVERY_CODE_SHAPE,
	normaliseRecoveryCode,
	pepperRecoveryCode,
	RECOVERY_CODE_COUNT,
	RECOVERY_CODE_ENTROPY_BYTES,
	RECOVERY_CODE_GROUP_SIZE,
	type RecoveryCodeService,
	recoveryCodeShapeOf,
} from "../src/core/factor/recovery/index.js";
import { toVisibleFailure } from "../src/core/http/error-map.js";
import type { KeyProvider } from "../src/core/keys/provider.js";
import { ANY_ADDITION } from "./auth-fixtures.js";
import { actorOfTestUser, createUser, dropSchema, openMigratedSchema } from "./db-fixtures.js";
import type { TestConnection } from "./db-postgres-connection.js";
import { resealDirectly, testSecurityState } from "./security-state-fixtures.js";
import {
	beginPendingState,
	pendingAuthenticationsOn,
	testKeyProvider,
	testKeyRing,
} from "./totp-fixtures.js";

let connection: TestConnection;
let schema: string;
let keys: KeyProvider;
let pending: PendingAuthenticationService;
let recovery: RecoveryCodeService;

interface StoredCode {
	code_hmac: Uint8Array;
	key_version: number;
}

async function readStoredCodes(userId: string): Promise<StoredCode[]> {
	return connection.query<StoredCode>(
		`SELECT code_hmac, key_version FROM ${schema}.recovery_code WHERE user_id = $1`,
		[userId],
	);
}

beforeAll(async () => {
	const migrated = await openMigratedSchema("recovery_codes");
	connection = migrated.connection;
	schema = migrated.schema;
	keys = testKeyProvider();
	pending = pendingAuthenticationsOn(connection, schema);
	recovery = createRecoveryCodeService({
		securityState: testSecurityState(connection, schema, keys),
		driver: connection,
		schema,
		keys,
		pending,
	});
});

afterAll(async () => {
	await dropSchema(connection, schema);
	await connection.close();
});

describe("S-RAND-3: ten codes of 160 bit, pairwise distinct, shown in groups", () => {
	it("hands out exactly ten", async () => {
		const actor = actorOfTestUser(await createUser(connection, schema));
		const { codes } = await recovery.generate({ guard: ANY_ADDITION, actor });
		expect(codes).toHaveLength(RECOVERY_CODE_COUNT);
	});

	it("carries 160 bit in each, as a base32 alphabet of 32 characters over 32 places", () => {
		expect(RECOVERY_CODE_ENTROPY_BYTES * 8).toBe(160);
		for (const code of createRecoveryCodeSet(DEFAULT_RECOVERY_CODE_SHAPE)) {
			expect(normaliseRecoveryCode(code)).toHaveLength((RECOVERY_CODE_ENTROPY_BYTES * 8) / 5);
		}
	});

	/** A.8 gives `groupSize` the default 5, and 32 base32 places do not divide by it evenly. */
	it("shows them in groups of the configured width, the last one short where it has to be", () => {
		expect(RECOVERY_CODE_GROUP_SIZE).toBe(5);
		for (const code of createRecoveryCodeSet(DEFAULT_RECOVERY_CODE_SHAPE)) {
			const groups = code.split("-");
			expect(groups).toHaveLength(Math.ceil(32 / RECOVERY_CODE_GROUP_SIZE));
			for (const group of groups.slice(0, -1)) {
				expect(group).toHaveLength(RECOVERY_CODE_GROUP_SIZE);
			}
			expect(groups.at(-1)).toHaveLength(32 % RECOVERY_CODE_GROUP_SIZE);
		}
	});

	it("draws the configured number of codes and groups them as configured", () => {
		const codes = createRecoveryCodeSet({ count: 4, groupSize: 8 });
		expect(codes).toHaveLength(4);
		for (const code of codes) {
			expect(code.split("-")).toHaveLength(4);
			expect(normaliseRecoveryCode(code)).toHaveLength(32);
		}
	});

	/** A count of nothing is an account with no way back in; a group of nothing never terminates. */
	it.each([
		{ count: 0, groupSize: 5 },
		{ count: -1, groupSize: 5 },
		{ count: 2.5, groupSize: 5 },
		{ count: 10, groupSize: 0 },
		{ count: 10, groupSize: -8 },
		{ count: Number.NaN, groupSize: Number.NaN },
	])("reads the unusable shape %j as the default", (configured) => {
		expect(recoveryCodeShapeOf(configured)).toStrictEqual(DEFAULT_RECOVERY_CODE_SHAPE);
	});

	it("reads an absent configuration as the default", () => {
		expect(recoveryCodeShapeOf(undefined)).toStrictEqual({ count: 10, groupSize: 5 });
		expect(recoveryCodeShapeOf({ count: 4 })).toStrictEqual({ count: 4, groupSize: 5 });
	});

	it("is pairwise distinct within a set and across sets", () => {
		const seen = new Set<string>();
		for (let round = 0; round < 200; round += 1) {
			const set = createRecoveryCodeSet(DEFAULT_RECOVERY_CODE_SHAPE);
			expect(new Set(set).size).toBe(RECOVERY_CODE_COUNT);
			for (const code of set) {
				seen.add(code);
			}
		}
		expect(seen.size).toBe(200 * RECOVERY_CODE_COUNT);
	});

	it("uses no character a reader can mistake for another", () => {
		for (const code of createRecoveryCodeSet(DEFAULT_RECOVERY_CODE_SHAPE)) {
			expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z-]+$/);
			expect(code).not.toMatch(/[ILOU]/);
		}
	});

	it("reads a code back however it was retyped", () => {
		const [code] = createRecoveryCodeSet(DEFAULT_RECOVERY_CODE_SHAPE);
		const canonical = normaliseRecoveryCode(code ?? "");
		expect(normaliseRecoveryCode(canonical.toLowerCase())).toBe(canonical);
		expect(normaliseRecoveryCode(canonical.replace(/(.{4})/g, "$1 "))).toBe(canonical);
		expect(normaliseRecoveryCode(canonical.replace(/0/g, "O").replace(/1/g, "l"))).toBe(canonical);
	});
});

describe("S-REST-3: the stored form is an HMAC and display is impossible", () => {
	it("stores one row per code, keyed by the HMAC, with the pepper version beside it", async () => {
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);
		const { codes } = await recovery.generate({ guard: ANY_ADDITION, actor });

		const stored = await readStoredCodes(userId);
		expect(stored).toHaveLength(RECOVERY_CODE_COUNT);

		const current = await keys.current("token-pepper");
		for (const row of stored) {
			expect(row.key_version).toBe(current.version);
			expect(row.code_hmac).toHaveLength(32);
		}

		const storedHmacs = new Set(stored.map((row) => Buffer.from(row.code_hmac).toString("hex")));
		for (const code of codes) {
			const { codeHmac } = await pepperRecoveryCode(keys, code);
			expect(storedHmacs.has(Buffer.from(codeHmac).toString("hex"))).toBe(true);
		}
	});

	it("keeps no code and no fragment of one in the row (S-REST-1)", async () => {
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);
		const { codes } = await recovery.generate({ guard: ANY_ADDITION, actor });

		const dumped = (await readStoredCodes(userId))
			.map((row) => Buffer.from(row.code_hmac))
			.map(
				(value) =>
					`${value.toString("latin1")}|${value.toString("base64")}|${value.toString("hex")}`,
			)
			.join("\n");

		for (const code of codes) {
			const canonical = normaliseRecoveryCode(code);
			expect(dumped).not.toContain(code);
			expect(dumped).not.toContain(canonical);
			expect(dumped).not.toContain(Buffer.from(canonical).toString("base64"));
		}
	});

	it("offers only a count, never the codes (3.15 B.6)", async () => {
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);
		await recovery.generate({ guard: ANY_ADDITION, actor });

		const remaining = await recovery.remaining({ actor });
		expect(remaining).toEqual({ remainingCount: RECOVERY_CODE_COUNT });
		expect(Object.keys(remaining)).toEqual(["remainingCount"]);
	});
});

describe("consumption is a DELETE … RETURNING on one row (S-RACE-4, 3.6)", () => {
	it("spends the code that was used and leaves the other nine", async () => {
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);
		const { codes } = await recovery.generate({ guard: ANY_ADDITION, actor });
		const [first] = codes;

		await recovery.verify({
			pendingToken: (await beginPendingState(pending, userId)).token,
			code: first ?? "",
		});

		expect(await recovery.remaining({ actor })).toEqual({ remainingCount: 9 });
	});

	/** T-REST-3's threshold is "3/3: success, refusal, success" — the third leg is a second, different code after the first is spent. */
	it("succeeds, refuses the same code, and succeeds again with a different one", async () => {
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);
		const { codes } = await recovery.generate({ guard: ANY_ADDITION, actor });
		const [first, second] = codes;

		const outcomes: string[] = [];
		for (const submitted of [first, first, second]) {
			outcomes.push(
				await recovery
					.verify({
						pendingToken: (await beginPendingState(pending, userId)).token,
						code: submitted ?? "",
					})
					.then(() => "accepted")
					.catch((cause: unknown) => toVisibleFailure(cause).error.code),
			);
		}

		expect(outcomes).toEqual(["accepted", "invalid_recovery_code", "accepted"]);
		expect(await recovery.remaining({ actor })).toEqual({ remainingCount: 8 });
	});

	it("refuses the same code a second time", async () => {
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);
		const { codes } = await recovery.generate({ guard: ANY_ADDITION, actor });
		const [first] = codes;

		await recovery.verify({
			pendingToken: (await beginPendingState(pending, userId)).token,
			code: first ?? "",
		});
		await expect(
			recovery.verify({
				pendingToken: (await beginPendingState(pending, userId)).token,
				code: first ?? "",
			}),
		).rejects.toMatchObject({ reason: "recovery_code_not_found" });
	});

	it("accepts a code retyped in lower case and without its groups", async () => {
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);
		const { codes } = await recovery.generate({ guard: ANY_ADDITION, actor });
		const [first] = codes;

		await recovery.verify({
			pendingToken: (await beginPendingState(pending, userId)).token,
			code: normaliseRecoveryCode(first ?? "").toLowerCase(),
		});
		expect(await recovery.remaining({ actor })).toEqual({ remainingCount: 9 });
	});

	it("refuses a code belonging to another account", async () => {
		const owner = await createUser(connection, schema);
		const stranger = await createUser(connection, schema);
		const { codes } = await recovery.generate({
			guard: ANY_ADDITION,
			actor: actorOfTestUser(owner),
		});
		await recovery.generate({ guard: ANY_ADDITION, actor: actorOfTestUser(stranger) });

		await expect(
			recovery.verify({
				pendingToken: (await beginPendingState(pending, stranger)).token,
				code: codes[0] ?? "",
			}),
		).rejects.toMatchObject({ reason: "recovery_code_not_found" });
		expect(await recovery.remaining({ actor: actorOfTestUser(owner) })).toEqual({
			remainingCount: RECOVERY_CODE_COUNT,
		});
	});

	it("answers an account that never generated a set the way it answers a wrong code", async () => {
		const never = await createUser(connection, schema);
		const withCodes = await createUser(connection, schema);
		await recovery.generate({ guard: ANY_ADDITION, actor: actorOfTestUser(withCodes) });

		const missing = await recovery
			.verify({
				pendingToken: (await beginPendingState(pending, never)).token,
				code: "AAAAAAAA-AAAAAAAA-AAAAAAAA-AAAAAAAA",
			})
			.then(() => null)
			.catch((cause: unknown) => toVisibleFailure(cause));
		const wrong = await recovery
			.verify({
				pendingToken: (await beginPendingState(pending, withCodes)).token,
				code: "AAAAAAAA-AAAAAAAA-AAAAAAAA-AAAAAAAA",
			})
			.then(() => null)
			.catch((cause: unknown) => toVisibleFailure(cause));

		expect(missing?.error.code).toBe("invalid_recovery_code");
		expect(missing?.error.code).toBe(wrong?.error.code);
		expect(missing?.error.message).toBe(wrong?.error.message);
		expect(missing?.error.httpStatus).toBe(401);
		expect(missing?.loggedReason).toBe("recovery_codes_never_generated");
		expect(wrong?.loggedReason).toBe("recovery_code_not_found");
	});
});

describe("generate replaces the whole set (3.15 B.6)", () => {
	it("deletes every earlier code, including the ones already spent from", async () => {
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);
		const first = await recovery.generate({ guard: ANY_ADDITION, actor });
		await recovery.verify({
			pendingToken: (await beginPendingState(pending, userId)).token,
			code: first.codes[0] ?? "",
		});

		const second = await recovery.generate({ guard: ANY_ADDITION, actor });

		expect(await recovery.remaining({ actor })).toEqual({ remainingCount: RECOVERY_CODE_COUNT });
		expect(new Set(second.codes)).not.toEqual(new Set(first.codes));
		await expect(
			recovery.verify({
				pendingToken: (await beginPendingState(pending, userId)).token,
				code: first.codes[1] ?? "",
			}),
		).rejects.toMatchObject({ reason: "recovery_code_not_found" });
	});

	it("takes the codes with the account (S-TOKEN-5)", async () => {
		const userId = await createUser(connection, schema);
		await recovery.generate({ guard: ANY_ADDITION, actor: actorOfTestUser(userId) });
		await connection.query(`DELETE FROM ${schema}.user WHERE id = $1`, [userId]);

		expect(await readStoredCodes(userId)).toHaveLength(0);
	});
});

describe("L-3: the pepper version travels with the code", () => {
	it("still finds a code written under a version that is no longer current", async () => {
		const ring = testKeyRing(2);
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);

		const beforeRotation = createRecoveryCodeService({
			securityState: testSecurityState(connection, schema, ring.providerAt(1, [1])),
			driver: connection,
			schema,
			pending,
			keys: ring.providerAt(1, [1]),
		});
		const { codes } = await beforeRotation.generate({ guard: ANY_ADDITION, actor });
		expect(new Set((await readStoredCodes(userId)).map((row) => row.key_version))).toEqual(
			new Set([1]),
		);

		const afterRotation = createRecoveryCodeService({
			securityState: testSecurityState(connection, schema, ring.providerAt(2)),
			driver: connection,
			schema,
			pending,
			keys: ring.providerAt(2),
		});
		await afterRotation.verify({
			pendingToken: (await beginPendingState(pending, userId)).token,
			code: codes[0] ?? "",
		});

		expect(await afterRotation.remaining({ actor })).toEqual({ remainingCount: 9 });
	});

	it("writes the new version once the set is regenerated", async () => {
		const ring = testKeyRing(2);
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);

		await createRecoveryCodeService({
			securityState: testSecurityState(connection, schema, ring.providerAt(1, [1])),
			driver: connection,
			schema,
			pending,
			keys: ring.providerAt(1, [1]),
		}).generate({ guard: ANY_ADDITION, actor });
		await createRecoveryCodeService({
			securityState: testSecurityState(connection, schema, ring.providerAt(2)),
			driver: connection,
			schema,
			pending,
			keys: ring.providerAt(2),
		}).generate({ guard: ANY_ADDITION, actor });

		expect(new Set((await readStoredCodes(userId)).map((row) => row.key_version))).toEqual(
			new Set([2]),
		);
	});

	it("answers a code whose version has left the ring the way it answers a wrong code (S-KEY-4)", async () => {
		const ring = testKeyRing(2);
		const userId = await createUser(connection, schema);
		const actor = actorOfTestUser(userId);

		const { codes } = await createRecoveryCodeService({
			securityState: testSecurityState(connection, schema, ring.providerAt(1, [1])),
			driver: connection,
			schema,
			pending,
			keys: ring.providerAt(1, [1]),
		}).generate({ guard: ANY_ADDITION, actor });
		//the seal follows the ring and only the codes stay under the dropped version (E-3165)
		await resealDirectly(connection, schema, ring.providerAt(2, [2]), userId);

		const withoutTheOldVersion = createRecoveryCodeService({
			securityState: testSecurityState(connection, schema, ring.providerAt(2, [2])),
			driver: connection,
			schema,
			pending,
			keys: ring.providerAt(2, [2]),
		});
		const failure = await withoutTheOldVersion
			.verify({
				pendingToken: (await beginPendingState(pending, userId)).token,
				code: codes[0] ?? "",
			})
			.then(() => null)
			.catch((cause: unknown) => toVisibleFailure(cause));

		expect(failure?.error.code).toBe("invalid_recovery_code");
		expect(failure?.loggedReason).toBe("recovery_codes_never_generated");
		expect(await withoutTheOldVersion.remaining({ actor })).toEqual({
			remainingCount: RECOVERY_CODE_COUNT,
		});
	});
});
