import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { testKeyProvider } from "./auth-fixtures.js";
import { resealDirectly } from "./security-state-fixtures.js";
import { jsonPost, mountWidest, signUpOn, type WidestMount } from "./widest-mount-fixtures.js";

/**
 * A passkey label is caller text that is stored and handed back on every list. It holds one to
 * 64 characters, at least one of them visible, and no control, format or line-separating
 * character, so no label can reorder or hide its neighbours on screen. Anything else is a caller
 * error, never a 500 and never a row.
 */

const TOKEN_KEYS = testKeyProvider();

let mount: WidestMount;

beforeAll(async () => {
	mount = await mountWidest("passkeylabel", { keys: TOKEN_KEYS });
});

afterAll(async () => {
	await mount.close();
});

async function accountWithACredential(): Promise<{ cookie: string; credentialId: string }> {
	const account = await signUpOn(mount);
	const [row] = await mount.connection.query<{ id: string }>(
		`INSERT INTO ${mount.schema}.webauthn_credential
		 (user_id, credential_id, public_key, backup_eligible, backup_state, user_verified_at_registration, label)
		 VALUES ($1, $2, $3, false, false, true, 'before') RETURNING id`,
		[account.userId, randomBytes(32), randomBytes(32)],
	);
	await resealDirectly(mount.connection, mount.schema, TOKEN_KEYS, account.userId);
	return { cookie: account.sessionCookie, credentialId: row?.id ?? "" };
}

async function storedLabel(credentialId: string): Promise<string | null> {
	const [row] = await mount.connection.query<{ label: string | null }>(
		`SELECT label FROM ${mount.schema}.webauthn_credential WHERE id = $1`,
		[credentialId],
	);
	return row?.label ?? null;
}

describe("renaming a passkey", () => {
	it.each([
		["a NUL byte", "a\u0000b"],
		["a line break", "first\nsecond"],
		["a lone surrogate", "a\ud800b"],
		["no character", ""],
		["65 characters", "x".repeat(65)],
		["a right-to-left override", "key\u202Eyek"],
		["a zero-width space", "key\u200B"],
		["a line separator", "first\u2028second"],
		["a paragraph separator", "first\u2029second"],
		["only spaces", "   "],
		["only a combining mark", "\u0301"],
	])("refuses a label with %s as invalid_input and keeps the old one", async (_case, label) => {
		const { cookie, credentialId } = await accountWithACredential();
		const answer = await mount.handler(
			jsonPost("/factor/webauthn/rename", { credentialId, label }, cookie),
		);
		expect(answer.status).toBe(400);
		expect(await answer.json()).toMatchObject({ error: { code: "invalid_input" } });
		expect(await storedLabel(credentialId)).toBe("before");
	});

	it("refuses a label of a megabyte as a caller error and stores nothing", async () => {
		const { cookie, credentialId } = await accountWithACredential();
		const answer = await mount.handler(
			jsonPost("/factor/webauthn/rename", { credentialId, label: "x".repeat(1024 * 1024) }, cookie),
		);
		expect(answer.status).toBeGreaterThanOrEqual(400);
		expect(answer.status).toBeLessThan(500);
		expect(await storedLabel(credentialId)).toBe("before");
	});

	it("stores a label of 64 characters, emoji counted as one", async () => {
		const { cookie, credentialId } = await accountWithACredential();
		const label = `${"🔑".repeat(2)}${"x".repeat(62)}`;
		const answer = await mount.handler(
			jsonPost("/factor/webauthn/rename", { credentialId, label }, cookie),
		);
		expect(answer.status).toBe(200);
		expect(await storedLabel(credentialId)).toBe(label);
	});
});
