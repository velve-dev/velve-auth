import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mintArtefact } from "../src/core/flows/artefact.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { confirmAddressOf, type MountedAuth, mountAuth, testKeyProvider } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

//a change link carries the address the request normalised, and its redemption checks it again
const PASSWORD = "correct-horse-battery-staple";
const keys = testKeyProvider();
let mounted: MountedAuth;
let accounts = 0;

beforeAll(async () => {
	mounted = await mountAuth("email_change_redeem_normalised", {
		keys,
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

async function signedUpAccount(): Promise<{ userId: string; email: string; cookie: string }> {
	accounts += 1;
	const email = `changer-${accounts}@example.com`;
	const answer = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	expect(answer.status).toBe(200);
	const { user } = (await answer.json()) as { user: { id: string } };
	await confirmAddressOf(mounted, email);
	const signedIn = await mounted.handler(
		postTo("/sign-in/password", { email, password: PASSWORD }),
	);
	const cookie =
		signedIn.headers
			.getSetCookie()
			.map((header) => header.split(";")[0] ?? "")
			.find((pair) => pair.startsWith(`${DEFAULT_COOKIE_NAMES.session}=`)) ?? "";
	return { userId: user.id, email, cookie };
}

async function changeLinkTo(
	account: { userId: string; email: string },
	address: string,
): Promise<string> {
	const minted = await mounted.connection.transaction((transaction) =>
		mintArtefact(
			transaction,
			{ schema: mounted.schema, keys },
			{
				purpose: "email_change",
				subject: { userId: account.userId },
				accountEmail: account.email,
				payload: { email: address },
			},
		),
	);
	return minted.token;
}

async function storedAddressOf(userId: string): Promise<string | undefined> {
	const [row] = await mounted.connection.query<{ email: string }>(
		`SELECT email FROM ${mounted.schema}.user WHERE id = $1`,
		[userId],
	);
	return row?.email;
}

describe("the redemption of an address change", () => {
	it.each([
		["an address in another case", "Moved@Example.com"],
		["an address with list syntax", "moved@example.com,other@example.com"],
		["an address with surrounding space", " moved@example.com "],
	])("refuses a link that carries %s and keeps the address", async (_case, address) => {
		const account = await signedUpAccount();
		const token = await changeLinkTo(account, address);

		const answer = await mounted.handler(
			postTo("/email/redeem-change", { token }, { Cookie: account.cookie }),
		);

		expect(answer.status).toBe(400);
		expect(((await answer.json()) as { error: { code: string } }).error.code).toBe("invalid_token");
		expect(await storedAddressOf(account.userId)).toBe(account.email);
	});

	it("takes a link that carries a normalised address", async () => {
		const account = await signedUpAccount();
		const moved = `moved-${accounts}@example.com`;
		const token = await changeLinkTo(account, moved);

		const answer = await mounted.handler(
			postTo("/email/redeem-change", { token }, { Cookie: account.cookie }),
		);

		expect(answer.status).toBe(200);
		expect(await storedAddressOf(account.userId)).toBe(moved);
	});
});
