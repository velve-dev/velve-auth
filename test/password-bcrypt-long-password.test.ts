import { hashSync } from "bcryptjs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createPasswordCredentialRepository } from "../src/core/password/credential.js";
import { MAXIMUM_STORED_MEMORY_KIB } from "../src/core/password/limits.js";
import { type MountedAuth, mountAuth, testKeyProvider } from "./auth-fixtures.js";
import { actorOfTestUser, dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

//bcrypt reads only the first 72 bytes, so a longer password that matched may not be the one the user chose
const KEYS = testKeyProvider();
const PREFIX = "p".repeat(72);
const CHOSEN = `${PREFIX}-the-users-real-tail`;
const VARIANT = `${PREFIX}-anything-else-at-all`;
let mounted: MountedAuth;

beforeAll(async () => {
	mounted = await mountAuth("bcrypt_long", {
		keys: KEYS,
		rateLimit: {
			perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
			perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
		},
	});
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

async function signIn(email: string, password: string): Promise<number> {
	return (await mounted.handler(postTo("/sign-in/password", { email, password }))).status;
}

async function schemeOf(userId: string): Promise<string | undefined> {
	const [row] = await mounted.connection.query<{ scheme: string }>(
		`SELECT scheme FROM ${mounted.schema}.password_credential WHERE user_id = $1`,
		[userId],
	);
	return row?.scheme;
}

async function accountWithImportedBcrypt(email: string, password: string): Promise<string> {
	const signedUp = await mounted.handler(postTo("/sign-up/passwordless", { email }));
	expect(signedUp.status).toBe(200);
	const userId = ((await signedUp.json()) as { user: { id: string } }).user.id;
	await createPasswordCredentialRepository({
		driver: mounted.connection,
		keys: KEYS,
		schema: mounted.schema,
		memoryCeilingKiB: MAXIMUM_STORED_MEMORY_KIB,
	}).write({
		actor: actorOfTestUser(userId),
		phc: hashSync(password, 4),
		scheme: "bcrypt",
		setBySessionId: null,
	});
	await mounted.reseal(userId);
	return userId;
}

//the background rehash runs after the answer, so the test waits until it would have written
async function afterTheRehashCouldHaveRun(userId: string, expected: string): Promise<void> {
	for (let attempt = 0; attempt < 40 && (await schemeOf(userId)) !== expected; attempt += 1) {
		await new Promise((resolve) => setTimeout(resolve, 50));
	}
}

describe("an imported bcrypt hash and a password longer than 72 bytes", () => {
	it("keeps the chosen password after a sign-in with another password of the same first 72 bytes", async () => {
		const email = "bcrypt-long@example.com";
		const userId = await accountWithImportedBcrypt(email, CHOSEN);

		expect(await signIn(email, VARIANT)).toBe(200);
		await afterTheRehashCouldHaveRun(userId, "argon2id");

		expect(await signIn(email, CHOSEN)).toBe(200);
	}, 60_000);

	it("still rehashes a bcrypt hash at a sign-in with a password of at most 72 bytes", async () => {
		const email = "bcrypt-short@example.com";
		const userId = await accountWithImportedBcrypt(email, "a password of ordinary length");

		expect(await signIn(email, "a password of ordinary length")).toBe(200);
		await afterTheRehashCouldHaveRun(userId, "argon2id");

		expect(await schemeOf(userId)).toBe("argon2id");
	}, 60_000);
});
