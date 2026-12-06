import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type MountedAuth, mountAuthInMode } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

//once the availability bucket is empty a sign-up must not tell a taken name from a free one (E-3991)
const PASSWORD = "correct-horse-battery-staple";
const AVAILABILITY_CAPACITY = 10;
let mounted: MountedAuth<"username_email">;
let attempts = 0;

beforeAll(async () => {
	mounted = await mountAuthInMode<"username_email">(
		"signup_full_availability",
		{ mode: "username_email" },
		{
			rateLimit: {
				perIpAddress: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
				perAccount: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
			},
		},
	);
	for (const name of ["taken", "alsotaken"]) {
		const created = await mounted.handler(
			postTo("/sign-up", { email: `${name}@example.com`, username: name, password: PASSWORD }),
		);
		expect(created.status).toBe(200);
	}
	//the two sign-ups above drew the bucket too, so it is refilled to its capacity before the probe
	await mounted.connection.query(`DELETE FROM ${mounted.schema}.rate_bucket`, []);
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

async function signUpAs(username: string): Promise<string> {
	attempts += 1;
	const answer = await mounted.handler(
		postTo("/sign-up", { email: `probe-${attempts}@example.com`, username, password: PASSWORD }),
	);
	return ((await answer.json()) as { error?: { code: string } }).error?.code ?? `${answer.status}`;
}

describe("a sign-up once the availability bucket is empty", () => {
	it("answers a taken and a free username alike", async () => {
		for (let probe = 0; probe < AVAILABILITY_CAPACITY; probe += 1) {
			await signUpAs("taken");
		}

		const taken = await signUpAs("alsotaken");
		const free = await signUpAs("freename123");

		expect([taken, free]).toStrictEqual(["rate_limited", "rate_limited"]);
	});
});
