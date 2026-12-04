import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { jsonPost, mountWidest, signUpOn, type WidestMount } from "./widest-mount-fixtures.js";

/**
 * A passkey finishing route reads the browser's WebAuthn response. Its shape is checked with the
 * route's input, before the challenge is spent, so a malformed body is answered invalid_input and
 * the same challenge can still finish the ceremony; it never reaches the verifier as a cast object.
 */

const MALFORMED: readonly (readonly [string, unknown])[] = [
	["an empty object", {}],
	["a numeric id", { id: 7, rawId: 7, type: "public-key", response: {} }],
	["no inner response", { id: "AAAA", rawId: "AAAA", type: "public-key" }],
	[
		"a numeric clientDataJSON",
		{
			id: "AAAA",
			rawId: "AAAA",
			type: "public-key",
			clientExtensionResults: {},
			response: { clientDataJSON: 1, authenticatorData: "AAAA", signature: "AAAA" },
		},
	],
	["another type", { id: "AAAA", rawId: "AAAA", type: "password", response: {} }],
];

let mount: WidestMount;

beforeAll(async () => {
	mount = await mountWidest("passkeyshape");
});

afterAll(async () => {
	await mount.close();
});

async function challengeCount(): Promise<number> {
	const [row] = await mount.connection.query<{ count: string }>(
		`SELECT count(*) AS count FROM ${mount.schema}.webauthn_challenge`,
		[],
	);
	return Number(row?.count ?? 0);
}

//setup only: confirms the address by SQL so the account may add a passkey (S-LINK-10)
async function confirmedAccountCookie(): Promise<string> {
	const account = await signUpOn(mount);
	await mount.connection.query(
		`UPDATE ${mount.schema}.user SET email_verified_at = now() WHERE id = $1`,
		[account.userId],
	);
	await mount.reseal(account.userId);
	return account.sessionCookie;
}

async function challengeTokenOf(answer: Response): Promise<string> {
	expect(answer.status).toBe(200);
	return ((await answer.json()) as { challengeToken: string }).challengeToken;
}

describe("a malformed passkey response", () => {
	for (const [name, response] of MALFORMED) {
		it(`with ${name} is refused at sign-in before the challenge is spent`, async () => {
			const challengeToken = await challengeTokenOf(
				await mount.handler(jsonPost("/sign-in/passkey/start", {})),
			);
			const before = await challengeCount();
			const answer = await mount.handler(
				jsonPost("/sign-in/passkey/finish", { challengeToken, response }),
			);
			expect(answer.status).toBe(400);
			expect(await answer.json()).toMatchObject({ error: { code: "invalid_input" } });
			expect(await challengeCount()).toBe(before);
		});

		it(`with ${name} is refused at registration before the challenge is spent`, async () => {
			const sessionCookie = await confirmedAccountCookie();
			const challengeToken = await challengeTokenOf(
				await mount.handler(jsonPost("/factor/webauthn/register/start", {}, sessionCookie)),
			);
			const before = await challengeCount();
			const answer = await mount.handler(
				jsonPost(
					"/factor/webauthn/register/finish",
					{ challengeToken, response, label: "Laptop" },
					sessionCookie,
				),
			);
			expect(answer.status).toBe(400);
			expect(await answer.json()).toMatchObject({ error: { code: "invalid_input" } });
			expect(await challengeCount()).toBe(before);
		});
	}
});
