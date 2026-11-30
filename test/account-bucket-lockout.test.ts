import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { type MountedAuth, mountAuth, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

const OWNER = "owner@example.com";
const OWNER_PASSWORD = "correct-horse-battery-staple";
const OWNER_ADDRESS = "203.0.113.5";
const STRANGER_ADDRESS = "198.51.100.7";
const ACCOUNT_CAPACITY = 5;
const CLIENT_HEADER = "x-test-client";

let mounted: MountedAuth;
let handler: (request: Request) => Promise<Response>;

beforeAll(async () => {
	mounted = await mountAuth("lockout", {
		webauthn: {
			relyingPartyId: "app.example.com",
			relyingPartyName: "Velve Auth tests",
			origins: [TEST_ORIGIN],
			userVerification: "required",
			recovery: { waitingPeriodInSeconds: () => 0 },
		},
	});
	handler = toWebHandler(mounted.auth, {
		connectionAddress: (request) => request.headers.get(CLIENT_HEADER),
	});
	const created = await handler(
		postTo(
			"/sign-up",
			{ email: OWNER, password: OWNER_PASSWORD },
			{ [CLIENT_HEADER]: OWNER_ADDRESS },
		),
	);
	expect(created.status).toBe(200);
}, 60_000);

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

function from(address: string, path: string, body: unknown): Promise<Response> {
	return handler(postTo(path, body, { [CLIENT_HEADER]: address }));
}

async function codeOf(answer: Response): Promise<string | null> {
	if (answer.status < 400) {
		return null;
	}
	return ((await answer.json()) as { error: { code: string } }).error.code;
}

async function statusesOf(attempts: number, attempt: () => Promise<Response>): Promise<number[]> {
	const statuses: number[] = [];
	for (let count = 0; count < attempts; count += 1) {
		statuses.push((await attempt()).status);
	}
	return statuses;
}

describe("a stranger who names an account cannot block its owner", () => {
	it("lets the owner sign in with the password after a stranger spent every attempt on the account", async () => {
		const stranger = await statusesOf(ACCOUNT_CAPACITY + 10, () =>
			from(STRANGER_ADDRESS, "/sign-in/password", { email: OWNER, password: "wrong-password-1" }),
		);
		expect(stranger.slice(0, ACCOUNT_CAPACITY)).toEqual(Array(ACCOUNT_CAPACITY).fill(401));
		expect(stranger.slice(ACCOUNT_CAPACITY)).toEqual(Array(10).fill(429));

		const owner = await from(OWNER_ADDRESS, "/sign-in/password", {
			email: OWNER,
			password: OWNER_PASSWORD,
		});

		expect(owner.status).toBe(200);
		expect(owner.headers.getSetCookie().join("\n")).toContain("__Host-velve_session=");
	});

	it("counts an account that exists and one that does not alike from one address", async () => {
		const attempt = (email: string) => () =>
			from("198.51.100.20", "/sign-in/password", { email, password: "wrong-password-1" });

		const known = await statusesOf(ACCOUNT_CAPACITY + 1, attempt(OWNER));
		const unknown = await statusesOf(ACCOUNT_CAPACITY + 1, attempt("nobody@example.com"));

		expect(known).toEqual(unknown);
		expect(known.at(-1)).toBe(429);
	});

	it.each([
		["/password/request-reset", { email: OWNER }],
		["/sign-in/magic-link/request", { email: OWNER }],
		["/passkey-recovery/request", { email: OWNER }],
		[
			"/password/redeem-reset-with-recovery-code",
			{ email: OWNER, recoveryCode: "aaaaa-bbbbb", newPassword: "another-horse-battery-staple" },
		],
	])("still answers the owner on %s after a stranger was refused there", async (path, body) => {
		const stranger = await statusesOf(ACCOUNT_CAPACITY + 3, () =>
			from(STRANGER_ADDRESS, path, body),
		);
		expect(stranger.slice(ACCOUNT_CAPACITY)).toEqual(Array(3).fill(429));

		const owner = await from(OWNER_ADDRESS, path, body);

		expect(await codeOf(owner)).not.toBe("rate_limited");
	});
});
