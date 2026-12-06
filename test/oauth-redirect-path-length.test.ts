import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { jsonPost, mountWidest, type WidestMount } from "./widest-mount-fixtures.js";

/**
 * `POST /sign-in/oauth/start` is anonymous and stores the caller's `redirectPath` in a new
 * `velve.oauth_flow` row. A path longer than any link a browser follows is refused before it is
 * written, so the address bucket alone cannot let a caller write megabytes into the database.
 */

const LONGEST_PATH = `/${"a".repeat(2047)}`;

let mount: WidestMount;

beforeAll(async () => {
	mount = await mountWidest("redirectlength");
});

afterAll(async () => {
	await mount.close();
});

async function longestStoredPath(): Promise<number> {
	const [stored] = await mount.connection.query<{ longest: number | null }>(
		`SELECT max(octet_length(redirect_path)) AS longest FROM ${mount.schema}.oauth_flow`,
		[],
	);
	return Number(stored?.longest ?? 0);
}

describe("the redirect path of an OAuth start", () => {
	it("is refused as invalid_input one character past 2048 and never stored", async () => {
		const answer = await mount.handler(
			jsonPost("/sign-in/oauth/start", { provider: "stubby", redirectPath: `${LONGEST_PATH}a` }),
		);
		expect(answer.status).toBe(400);
		expect(await answer.json()).toMatchObject({ error: { code: "invalid_input" } });
		expect(await longestStoredPath()).toBeLessThanOrEqual(LONGEST_PATH.length);
	});

	it("is refused as invalid_input at a megabyte", async () => {
		const answer = await mount.handler(
			jsonPost("/sign-in/oauth/start", {
				provider: "stubby",
				redirectPath: `/${"a".repeat(1024 * 1024)}`,
			}),
		);
		expect(answer.status).toBeGreaterThanOrEqual(400);
		expect(answer.status).toBeLessThan(500);
		expect(await longestStoredPath()).toBeLessThanOrEqual(LONGEST_PATH.length);
	});

	it("is accepted at 2048 characters", async () => {
		const answer = await mount.handler(
			jsonPost("/sign-in/oauth/start", { provider: "stubby", redirectPath: LONGEST_PATH }),
		);
		expect(answer.status).toBe(200);
		expect(await longestStoredPath()).toBe(LONGEST_PATH.length);
	});

	it.each([
		"https://evil.example.net/",
		"//evil.example.net/",
		"/%2F%2Fevil.example.net/",
		"/\\evil.example.net/",
	])("refuses %j, which leaves the site", async (redirectPath) => {
		const answer = await mount.handler(
			jsonPost("/sign-in/oauth/start", { provider: "stubby", redirectPath }),
		);
		expect(answer.status).toBe(400);
	});
});
