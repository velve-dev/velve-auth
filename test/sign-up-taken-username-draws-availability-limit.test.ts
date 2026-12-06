import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type MountedAuth, mountAuthInMode, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

//a sign-up that answers username_taken tells what the availability route tells, so it draws that route's limit
const PASSWORD = "correct-horse-battery-staple";
const AVAILABILITY_CAPACITY = 10;
let mounted: MountedAuth<"username_email">;
let attempts = 0;

beforeAll(async () => {
	mounted = await mountAuthInMode<"username_email">(
		"signup_taken_username_limit",
		{ mode: "username_email" },
		{
			rateLimit: {
				perIpAddress: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
				perAccount: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
			},
		},
	);
	const created = await mounted.handler(
		postTo("/sign-up", { email: "taken@example.com", username: "taken", password: PASSWORD }),
	);
	expect(created.status).toBe(200);
	//the sign-up above named a username and drew the bucket too, so the probe starts with it full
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

async function availabilityOf(username: string): Promise<number> {
	return (
		await mounted.handler(
			new Request(`https://api.example.com/username/available?username=${username}`, {
				headers: { Origin: TEST_ORIGIN },
			}),
		)
	).status;
}

describe("a sign-up that answers username_taken", () => {
	it("draws the availability route's address bucket, so probing names by sign-up is no faster", async () => {
		const answers: string[] = [];
		for (let probe = 0; probe <= AVAILABILITY_CAPACITY; probe += 1) {
			answers.push(await signUpAs("taken"));
		}

		expect(answers).toStrictEqual([
			...Array.from({ length: AVAILABILITY_CAPACITY }, () => "username_taken"),
			"rate_limited",
		]);
		expect(await availabilityOf("someone")).toBe(429);
	});
});
