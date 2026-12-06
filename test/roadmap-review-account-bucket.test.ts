import { afterEach, describe, expect, it } from "vitest";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { mountAuth, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { createHarness, requestTo } from "./http-fixtures.js";
import { type Harness, NO_LIMIT, openLimitHarness, signInRequest } from "./limit-fixtures.js";

const ACCOUNT = { capacity: 5, refillPerSecond: 1 / 300 };
const CLIENT_HEADER = "x-test-client";
const OWNER_ADDRESS = "203.0.113.5";
const CEILING_IN_ADDRESSES = 20;

let harness: Harness | null = null;

afterEach(async () => {
	await harness?.close();
	harness = null;
});

async function openAddressedHarness(): Promise<Harness> {
	harness = await openLimitHarness({
		signIn: { perIpAddress: "none", perAccount: ACCOUNT },
		probe: NO_LIMIT,
		connectionAddress: (request) => request.headers.get(CLIENT_HEADER),
	});
	return harness;
}

async function attemptFrom(open: Harness, address: string, password = "wrong-horse") {
	const request = signInRequest("/sign-in/password", {
		identifier: "owner@example.com",
		password,
	});
	request.headers.set(CLIENT_HEADER, address);
	return open.handle(request);
}

async function spendEveryTokenFrom(open: Harness, addresses: readonly string[]): Promise<void> {
	for (const address of addresses) {
		for (let attempt = 0; attempt < ACCOUNT.capacity; attempt += 1) {
			await attemptFrom(open, address);
		}
	}
}

describe("the account ceiling under an attacker who names the owner", () => {
	it("keeps the owner's password sign-in open while one IPv6 /56 spreads guesses over twenty of its /64s", async () => {
		const open = await openAddressedHarness();
		//one home connection is commonly delegated a /56, which holds 256 /64s
		const oneSubscriber = Array.from(
			{ length: CEILING_IN_ADDRESSES },
			(_, index) => `2001:db8:0:${(0x100 + index).toString(16)}::1`,
		);
		await spendEveryTokenFrom(open, oneSubscriber);

		const owner = await attemptFrom(open, OWNER_ADDRESS, "correct-horse");

		expect(owner.status).toBe(200);
		expect(await owner.json()).toEqual({ signedIn: true });
	}, 60_000);

	it("leaves the owner's own account bucket untouched by attempts the ceiling refused", async () => {
		const open = await openAddressedHarness();
		const manyNetworks = Array.from(
			{ length: CEILING_IN_ADDRESSES },
			(_, index) => `${11 + index}.1.2.3`,
		);
		await spendEveryTokenFrom(open, manyNetworks);
		for (let attempt = 0; attempt < ACCOUNT.capacity; attempt += 1) {
			expect((await attemptFrom(open, OWNER_ADDRESS, "correct-horse")).status).toBe(429);
		}

		//one ceiling token comes back; the owner's own bucket must still hold what it held
		open.clock.advanceBySeconds(1 / (ACCOUNT.refillPerSecond * CEILING_IN_ADDRESSES));

		expect((await attemptFrom(open, OWNER_ADDRESS, "correct-horse")).status).toBe(200);
	}, 60_000);
});

describe("an address that counts in the shared bucket is reported", () => {
	it("warns when connectionAddress gives an address that cannot be read", async () => {
		const { environment, logs } = createHarness();
		//several platforms and proxies write the port beside the address
		const handler = toWebHandler(
			{ http: environment },
			{ connectionAddress: () => `${OWNER_ADDRESS}:51234` },
		);

		await handler(requestTo("/test/sign-in", { body: { identifier: "someone@example.com" } }));

		const warnings = logs.filter(
			(line) => line.level === "warn" && line.message.includes("connectionAddress"),
		);
		expect(warnings).toHaveLength(1);
	});

	it("does not silently count a server-method sign-in without ipAddress in the shared bucket", async () => {
		const mounted = await mountAuth("review_server_address");
		try {
			//the call shape usage.md shows for a server method
			const outcome = await mounted.auth.signIn
				.password({
					email: "owner@example.com",
					password: "wrong-password-1",
					origin: TEST_ORIGIN,
				})
				.then(
					() => "answered",
					(error: { code?: string }) => error.code ?? "thrown",
				);
			const warned = mounted.log.lines.some(
				(line) => line.level === "warn" && /ipAddress|shared|bucket/.test(line.message),
			);

			expect(outcome !== "invalid_credentials" || warned).toBe(true);
		} finally {
			await dropSchema(mounted.connection, mounted.schema);
			await mounted.connection.close();
		}
	});
});
