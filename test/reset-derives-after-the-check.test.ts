import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

//the counter sits under the real derivation, so every Argon2id the server runs is counted
const derivations: string[] = [];

vi.mock("@noble/hashes/argon2.js", async (importOriginal) => {
	const original = await importOriginal<typeof import("@noble/hashes/argon2.js")>();
	return {
		...original,
		argon2idAsync: (...args: Parameters<typeof original.argon2idAsync>) => {
			derivations.push("argon2id");
			return original.argon2idAsync(...args);
		},
	};
});

vi.doMock("hash-wasm", () => {
	throw new Error("the accelerator is out of the way for this count");
});

const { confirmAddressOf, mountAuth } = await import("./auth-fixtures.js");
const { DEFAULT_COOKIE_NAMES } = await import("../src/core/http/cookies.js");
const { dropSchema } = await import("./db-fixtures.js");
const { postTo } = await import("./flows-fixtures.js");

const OWNER = "owner@example.com";
const NEW_PASSWORD = "correct-horse-battery-staple";
let mounted: Awaited<ReturnType<typeof mountAuth>>;
let codes: readonly string[] = [];

beforeAll(async () => {
	mounted = await mountAuth("reset_derives_after", {
		rateLimit: {
			perIpAddress: { capacity: 1000, refillPerSecond: 1000 },
			perAccount: { capacity: 1000, refillPerSecond: 1000 },
		},
	});
	const signedUp = await mounted.handler(
		postTo("/sign-up", { email: OWNER, password: NEW_PASSWORD }),
	);
	await confirmAddressOf(mounted, OWNER);
	const session = signedUp.headers
		.getSetCookie()
		.map((header) => header.split(";")[0] ?? "")
		.find((pair) => pair.startsWith(`${DEFAULT_COOKIE_NAMES.session}=`));
	const generated = await mounted.handler(
		postTo("/factor/recovery/generate", {}, { Cookie: session ?? "" }),
	);
	expect(generated.status).toBe(200);
	({ codes } = (await generated.json()) as { codes: readonly string[] });
}, 60_000);

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

async function derivationsFor(
	path: string,
	body: unknown,
): Promise<{ status: number; count: number }> {
	derivations.length = 0;
	const answer = await mounted.handler(postTo(path, body));
	return { status: answer.status, count: derivations.length };
}

describe("a password reset derives the new password only after the link or the code checked out", () => {
	it("derives nothing for an invented reset token", async () => {
		expect(
			await derivationsFor("/password/redeem-reset", {
				token: "invented-token-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				newPassword: NEW_PASSWORD,
			}),
		).toStrictEqual({ status: 400, count: 0 });
	});

	it.each([
		["an unknown address", "nobody@example.com"],
		["a known address", OWNER],
	])("derives nothing for a wrong recovery code and %s", async (_case, email) => {
		expect(
			await derivationsFor("/password/redeem-reset-with-recovery-code", {
				email,
				recoveryCode: "aaaaa-bbbbb",
				newPassword: NEW_PASSWORD,
			}),
		).toStrictEqual({ status: 401, count: 0 });
	});

	it("derives the new password once for the account's own code", async () => {
		expect(
			await derivationsFor("/password/redeem-reset-with-recovery-code", {
				email: OWNER,
				recoveryCode: codes[0],
				newPassword: "another correct horse battery staple",
			}),
		).toStrictEqual({ status: 200, count: 1 });
	});
});
