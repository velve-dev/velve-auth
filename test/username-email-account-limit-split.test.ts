import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type MountedAuth, mountAuthInMode } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

//an account named by its address and by its username must not get the configured limit twice
const PASSWORD = "correct-horse-battery-staple";
const ACCOUNT_CAPACITY = 4;
const HOLDER = { email: "holder@example.com", username: "holder" };
let mounted: MountedAuth<"username_email">;

beforeAll(async () => {
	mounted = await mountAuthInMode<"username_email">(
		"username_email_split_limit",
		{ mode: "username_email" },
		{
			rateLimit: {
				perIpAddress: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
				perAccount: { capacity: ACCOUNT_CAPACITY, refillPerSecond: 0 },
			},
		},
	);
	const created = await mounted.handler(postTo("/sign-up", { ...HOLDER, password: PASSWORD }));
	expect(created.status).toBe(200);
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

async function codeOf(answer: Response): Promise<string> {
	return ((await answer.json()) as { error?: { code: string } }).error?.code ?? `${answer.status}`;
}

describe("the account limit in username_email mode", () => {
	it.each([
		["a password sign-in", "/sign-in/password", { password: "a wrong password" }],
		[
			"a recovery-code reset",
			"/password/redeem-reset-with-recovery-code",
			{ recoveryCode: "aaaaa-bbbbb", newPassword: PASSWORD },
		],
	])(
		"gives %s the configured attempts across both identifier forms together",
		async (_case, path, rest) => {
			const answers: string[] = [];
			for (let round = 0; round < ACCOUNT_CAPACITY; round += 1) {
				for (const emailOrUsername of [HOLDER.email, HOLDER.username]) {
					answers.push(
						await codeOf(await mounted.handler(postTo(path, { emailOrUsername, ...rest }))),
					);
				}
			}

			expect(answers.filter((code) => code !== "rate_limited")).toHaveLength(ACCOUNT_CAPACITY);
		},
	);
});
