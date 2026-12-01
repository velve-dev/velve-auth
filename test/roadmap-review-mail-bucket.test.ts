import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { type MountedAuth, mountAuth } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

const OWNER = "owner@example.com";
const OWNER_PASSWORD = "correct-horse-battery-staple";
const OWNER_ADDRESS = "203.0.113.5";
const STRANGER_ADDRESS = "198.51.100.7";
const MAIL_CAPACITY = 5;
const CLIENT_HEADER = "x-test-client";

let mounted: MountedAuth;
let handler: (request: Request) => Promise<Response>;

beforeAll(async () => {
	mounted = await mountAuth("review_mail");
	handler = toWebHandler(mounted.auth, {
		connectionAddress: (request) => request.headers.get(CLIENT_HEADER),
	});
	const created = await from(OWNER_ADDRESS, "/sign-up", { email: OWNER, password: OWNER_PASSWORD });
	expect(created.status).toBe(200);
}, 60_000);

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

function from(address: string, path: string, body: unknown): Promise<Response> {
	return handler(postTo(path, body, { [CLIENT_HEADER]: address }));
}

async function requestResetsFrom(address: string, email: string): Promise<void> {
	for (let attempt = 0; attempt < MAIL_CAPACITY; attempt += 1) {
		expect((await from(address, "/password/request-reset", { email })).status).toBeLessThan(300);
	}
}

describe("the recipient's mail bucket under a stranger who names the owner", () => {
	it("still mails the owner a magic link after a stranger requested resets from one address", async () => {
		await requestResetsFrom(STRANGER_ADDRESS, OWNER);
		mounted.email.clear();

		const owner = await from(OWNER_ADDRESS, "/sign-in/magic-link/request", { email: OWNER });

		expect(owner.status).toBeLessThan(300);
		expect(mounted.email.kinds()).toEqual(["magic_link"]);
	});

	it("calls send as often for a taken address as for a free one once both inboxes are spent", async () => {
		const taken = "taken@example.com";
		const free = "free@example.com";
		expect(
			(await from("192.0.2.40", "/sign-up", { email: taken, password: OWNER_PASSWORD })).status,
		).toBe(200);
		await requestResetsFrom("198.51.100.40", taken);
		await requestResetsFrom("198.51.100.40", free);

		mounted.email.clear();
		await from("192.0.2.41", "/sign-up", { email: taken, password: OWNER_PASSWORD });
		const sentForTaken = mounted.email.count;
		mounted.email.clear();
		await from("192.0.2.41", "/sign-up", { email: free, password: OWNER_PASSWORD });
		const sentForFree = mounted.email.count;

		expect(sentForTaken).toBe(sentForFree);
	});
});
