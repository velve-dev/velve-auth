import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type MountedAuth, mountAuthInMode } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

//each identifier form gets a whole share of the account limit, so an odd capacity draws as well as an even one (E-3992)
const PASSWORD = "correct-horse-battery-staple";
const DEFAULT_ACCOUNT_CAPACITY = 5;
const ROUTES = [
	["a password sign-in", "/sign-in/password", { password: "a wrong password" }],
	[
		"a recovery-code reset",
		"/password/redeem-reset-with-recovery-code",
		{ recoveryCode: "aaaaa-bbbbb", newPassword: "another long enough password" },
	],
] as const;

async function codeOf(answer: Response): Promise<string> {
	return ((await answer.json()) as { error?: { code: string } }).error?.code ?? `${answer.status}`;
}

/** the tokens one identifier form gets of a configured account capacity */
function shareOf(capacity: number): number {
	return Math.max(1, Math.floor(capacity / 2));
}

async function mounted(
	prefix: string,
	capacity: number | null,
): Promise<MountedAuth<"username_email">> {
	return mountAuthInMode<"username_email">(
		prefix,
		{ mode: "username_email" },
		capacity === null
			? {}
			: {
					rateLimit: {
						perIpAddress: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
						perAccount: { capacity, refillPerSecond: 0 },
					},
				},
	);
}

async function closed(auth: MountedAuth<"username_email">): Promise<void> {
	await dropSchema(auth.connection, auth.schema);
	await auth.connection.close();
}

let accounts = 0;

async function newAccount(
	auth: MountedAuth<"username_email">,
): Promise<{ email: string; username: string }> {
	accounts += 1;
	const account = { email: `holder${accounts}@example.com`, username: `holder${accounts}` };
	const created = await auth.handler(postTo("/sign-up", { ...account, password: PASSWORD }));
	expect(created.status).toBe(200);
	return account;
}

async function admittedAcrossBothForms(
	auth: MountedAuth<"username_email">,
	path: string,
	rest: Readonly<Record<string, string>>,
	rounds: number,
): Promise<string[]> {
	const account = await newAccount(auth);
	const answers: string[] = [];
	for (let round = 0; round < rounds; round += 1) {
		for (const emailOrUsername of [account.email, account.username]) {
			answers.push(await codeOf(await auth.handler(postTo(path, { emailOrUsername, ...rest }))));
		}
	}
	return answers;
}

describe("username_email mode under the default rate limit", () => {
	let auth: MountedAuth<"username_email">;

	beforeAll(async () => {
		auth = await mounted("username_email_default_limit", null);
	});

	afterAll(() => closed(auth));

	it("signs the owner in with the right password", async () => {
		const account = await newAccount(auth);

		const answer = await auth.handler(
			postTo("/sign-in/password", { emailOrUsername: account.username, password: PASSWORD }),
		);

		expect(answer.status).toBe(200);
	});

	it("answers a recovery-code reset with a wrong code as a wrong code", async () => {
		const account = await newAccount(auth);

		const answer = await auth.handler(
			postTo("/password/redeem-reset-with-recovery-code", {
				emailOrUsername: account.username,
				recoveryCode: "aaaaa-bbbbb",
				newPassword: "another long enough password",
			}),
		);

		expect(await codeOf(answer)).toBe("invalid_recovery_code");
	});

	it.each(ROUTES)(
		"gives %s two whole tokens per identifier form of the default five",
		async (_case, path, rest) => {
			const answers = await admittedAcrossBothForms(auth, path, rest, DEFAULT_ACCOUNT_CAPACITY);

			expect(answers).not.toContain("500");
			expect(answers.filter((code) => code !== "rate_limited")).toHaveLength(
				2 * shareOf(DEFAULT_ACCOUNT_CAPACITY),
			);
		},
	);
});

describe.each([1, 3, 5])("username_email mode with an account capacity of %i", (capacity) => {
	let auth: MountedAuth<"username_email">;

	beforeAll(async () => {
		auth = await mounted(`username_email_capacity_${capacity}`, capacity);
	});

	afterAll(() => closed(auth));

	it.each(ROUTES)(
		"gives %s a whole share per identifier form and never an internal error",
		async (_case, path, rest) => {
			const answers = await admittedAcrossBothForms(auth, path, rest, capacity + 1);

			expect(answers).not.toContain("500");
			expect(answers.filter((code) => code !== "rate_limited")).toHaveLength(2 * shareOf(capacity));
		},
	);
});
