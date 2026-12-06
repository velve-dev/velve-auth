import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { createPasswordCredentialRepository } from "../src/core/password/credential.js";
import { MAXIMUM_STORED_MEMORY_KIB } from "../src/core/password/limits.js";
import { createVelveAuth } from "../src/index.js";
import {
	configFor,
	confirmAddressOf,
	type MountedAuth,
	mountAuth,
	testKeyProvider,
} from "./auth-fixtures.js";
import { actorOfTestUser, dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";
import { storedHashesFor } from "./password-fixtures.js";

//the minimum applies where a password is chosen, never where one is presented (E-3985)
const FOURTEEN = "fourteen-chars";
const FIFTEEN = "fifteen-letters";
const TEN = "ten-chars!";
//a password below the default and above the floor, which an earlier system let users choose
const NINE = "imported9";
const RATES = {
	perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
	perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
};
const keys = testKeyProvider();
let standard: MountedAuth;
let lenient: (request: Request) => Promise<Response>;
let accounts = 0;

beforeAll(async () => {
	expect([FOURTEEN.length, FIFTEEN.length, TEN.length, NINE.length]).toStrictEqual([14, 15, 10, 9]);
	standard = await mountAuth("password_minimum_default", {
		keys,
		rateLimit: RATES,
		password: { acceptLegacy: ["bcrypt", "scrypt"] },
		recoveryCodes: { count: 10, groupSize: 5 },
	});
	//an instance an application ran under minimumLength 8, on the same schema and keys
	const before = createVelveAuth(
		configFor({
			database: standard.connection,
			schema: standard.schema,
			keys,
			rateLimit: RATES,
			password: { minimumLength: 8 },
		}),
	);
	lenient = toWebHandler(before, { connectionAddress: () => "192.0.2.1" });
});

afterAll(async () => {
	await dropSchema(standard.connection, standard.schema);
	await standard.connection.close();
});

function nextEmail(): string {
	accounts += 1;
	return `length${accounts}@example.com`;
}

function sessionOf(answer: Response): Record<string, string> {
	const pair = answer.headers
		.getSetCookie()
		.map((header) => header.split(";")[0] ?? "")
		.find((cookie) => cookie.startsWith(`${DEFAULT_COOKIE_NAMES.session}=`));
	if (pair === undefined) {
		throw new Error(`the answer (${answer.status}) set no session`);
	}
	return { Cookie: pair };
}

async function codeOf(answer: Response): Promise<string> {
	if (answer.status === 204) {
		return "204";
	}
	return ((await answer.json()) as { error?: { code: string } }).error?.code ?? `${answer.status}`;
}

async function userIdOf(email: string): Promise<string> {
	const [row] = await standard.connection.query<{ id: string }>(
		`SELECT id FROM ${standard.schema}.user WHERE email = $1`,
		[email],
	);
	return row?.id ?? "";
}

describe("the default minimum length of 15", () => {
	it("is what a configuration without minimumLength resolves to", async () => {
		const answers = [];
		for (const password of [FOURTEEN, FIFTEEN]) {
			answers.push(
				await codeOf(await standard.handler(postTo("/sign-up", { email: nextEmail(), password }))),
			);
		}

		expect(answers).toStrictEqual(["password_unacceptable", "200"]);
	});

	it("lets a ten-character password set under minimumLength 8 sign in and be changed", async () => {
		const email = nextEmail();
		expect((await lenient(postTo("/sign-up", { email, password: TEN }))).status).toBe(200);

		const signedIn = await standard.handler(postTo("/sign-in/password", { email, password: TEN }));
		expect(signedIn.status).toBe(200);
		const change = (newPassword: string) =>
			standard.handler(
				postTo("/password/change", { currentPassword: TEN, newPassword }, sessionOf(signedIn)),
			);

		expect([await codeOf(await change(FOURTEEN)), (await change(FIFTEEN)).status]).toStrictEqual([
			"password_unacceptable",
			200,
		]);
	});

	it.each(["bcrypt", "scrypt"] as const)(
		"verifies an imported %s hash of a nine-character password",
		async (scheme) => {
			const email = nextEmail();
			expect((await standard.handler(postTo("/sign-up/passwordless", { email }))).status).toBe(200);
			const userId = await userIdOf(email);
			await createPasswordCredentialRepository({
				driver: standard.connection,
				keys,
				schema: standard.schema,
				memoryCeilingKiB: MAXIMUM_STORED_MEMORY_KIB,
			}).write({
				actor: actorOfTestUser(userId),
				phc: (await storedHashesFor(NINE)).byScheme[scheme],
				scheme,
				setBySessionId: null,
			});
			await standard.reseal(userId);

			const signedIn = await standard.handler(
				postTo("/sign-in/password", { email, password: NINE }),
			);

			expect(signedIn.status).toBe(200);
		},
	);

	it("refuses 14 characters and accepts 15 at password.set", async () => {
		const signedUp = await standard.handler(
			postTo("/sign-up/passwordless", { email: nextEmail() }),
		);
		const set = (newPassword: string) =>
			standard.handler(postTo("/password/set", { newPassword }, sessionOf(signedUp)));

		expect([await codeOf(await set(FOURTEEN)), (await set(FIFTEEN)).status]).toStrictEqual([
			"password_unacceptable",
			200,
		]);
	});

	it("refuses 14 characters and accepts 15 at a mailed reset", async () => {
		const email = nextEmail();
		await standard.handler(postTo("/sign-up", { email, password: FIFTEEN }));
		standard.email.clear();
		await standard.handler(postTo("/password/request-reset", { email }));
		const message = standard.email.messages.find((sent) => sent.kind === "password_reset");
		if (message === undefined || message.kind !== "password_reset") {
			throw new Error("no reset message was sent");
		}
		const redeem = (newPassword: string) =>
			standard.handler(postTo("/password/redeem-reset", { token: message.token, newPassword }));

		expect([
			await codeOf(await redeem(FOURTEEN)),
			(await redeem(`${FIFTEEN}!`)).status,
		]).toStrictEqual(["password_unacceptable", 200]);
	});

	it("refuses 14 characters and accepts 15 at a recovery-code reset", async () => {
		const email = nextEmail();
		const signedUp = await standard.handler(postTo("/sign-up", { email, password: FIFTEEN }));
		await confirmAddressOf(standard, email);
		const generated = await standard.handler(
			postTo("/factor/recovery/generate", {}, sessionOf(signedUp)),
		);
		const [code] = ((await generated.json()) as { codes: readonly string[] }).codes;
		const redeem = (newPassword: string) =>
			standard.handler(
				postTo("/password/redeem-reset-with-recovery-code", {
					email,
					recoveryCode: code,
					newPassword,
				}),
			);

		expect([
			await codeOf(await redeem(FOURTEEN)),
			(await redeem(`${FIFTEEN}!`)).status,
		]).toStrictEqual(["password_unacceptable", 200]);
	});
});
