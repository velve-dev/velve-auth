import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type MountedAuth, mountAuth } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

let mounted: MountedAuth;

beforeAll(async () => {
	mounted = await mountAuth("user_enable_logged");
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

describe("the operator log of user.disable and user.enable", () => {
	it("records both, naming the account and never its address", async () => {
		const answer = await mounted.handler(
			postTo("/sign-up", { email: "switched@example.com", password: "a long enough password" }),
		);
		const { user } = (await answer.json()) as { user: { id: string } };
		const first = mounted.log.lines.length;

		await mounted.auth.user.disable({ userId: user.id, reason: "ticket 4711" });
		await mounted.auth.user.enable({ userId: user.id });

		const logged = mounted.log.lines.slice(first);
		expect(logged.filter((line) => line.message.startsWith("account "))).toStrictEqual([
			{
				level: "warn",
				message: "account disabled",
				fields: { userId: user.id, reason: "ticket 4711" },
			},
			{ level: "warn", message: "account enabled", fields: { userId: user.id } },
		]);
		expect(JSON.stringify(logged)).not.toContain("switched@example.com");
	});
});
