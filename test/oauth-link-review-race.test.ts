import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { VelveAuthConfig } from "../src/core/auth/config.js";
import type { Driver } from "../src/core/db/driver.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { createVelveAuth } from "../src/index.js";
import { TEST_ORIGIN, testKeyProvider } from "./auth-fixtures.js";
import { dropSchema, openMigratedSchema } from "./db-fixtures.js";
import { openTestConnection, type TestConnection } from "./db-postgres-connection.js";
import { backendPidOf, HeldDriver, waitUntilWaitingForALock } from "./lock-order-fixtures.js";
import { codeCarrying, createStubProvider, oauthConfigFor } from "./oauth-provider.js";

/**
 * Two callbacks of one provider identity that no account holds yet (a double submit, or two tabs)
 * sign up at the same time. The second meets `user_email_key` once the first commits, and by then
 * the address belongs to the account that holds this very identity. Telling that caller to sign
 * in elsewhere and link the provider is wrong: the identity is already linked, and a sign-in
 * without a race signs the same person in.
 */

const ADDRESS = "double-submit@example.com";
const SUBJECT = "one-subject-two-callbacks";
const AFTER_THE_ACCOUNT_INSERT = /INSERT INTO \S*identity/;

type Handler = (request: Request) => Promise<Response>;

let schema: string;
let observer: TestConnection;
let firstConnection: TestConnection;
let secondConnection: TestConnection;
let held: HeldDriver;
let first: Handler;
let second: Handler;
const keys = testKeyProvider();

async function handlerOver(database: Driver, address: string): Promise<Handler> {
	const provider = await createStubProvider({
		claims: { sub: SUBJECT, email: ADDRESS, email_verified: true },
	});
	const config = {
		identity: { mode: "email" },
		database,
		schema,
		keys,
		origins: [TEST_ORIGIN],
		email: { send: () => Promise.resolve() },
		oauth: oauthConfigFor({ openIdConnect: false }),
		fetch: provider.fetch,
	} as unknown as VelveAuthConfig<"email">;
	return toWebHandler(createVelveAuth(config), { connectionAddress: () => address });
}

beforeAll(async () => {
	const migrated = await openMigratedSchema("oauthlinkreviewrace");
	schema = migrated.schema;
	observer = migrated.connection;
	firstConnection = await openTestConnection();
	secondConnection = await openTestConnection();
	held = new HeldDriver(firstConnection);
	first = await handlerOver(held, "203.0.113.21");
	second = await handlerOver(secondConnection, "203.0.113.22");
}, 120_000);

afterAll(async () => {
	await dropSchema(observer, schema);
	await Promise.all([observer.close(), firstConnection.close(), secondConnection.close()]);
});

interface Started {
	readonly pointer: string;
	readonly state: string;
}

async function startFlow(handler: Handler): Promise<Started> {
	const response = await handler(
		new Request("https://api.example.com/sign-in/oauth/start", {
			method: "POST",
			headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json" },
			body: JSON.stringify({ provider: "stubby" }),
		}),
	);
	const body = (await response.json()) as {
		authorizationUrl: string;
		stateCookie: { value: string };
	};
	return {
		pointer: body.stateCookie.value,
		state: new URL(body.authorizationUrl).searchParams.get("state") ?? "",
	};
}

function callbackFor(started: Started): Request {
	return new Request(
		`https://api.example.com/sign-in/oauth/callback/stubby?code=${codeCarrying(null)}&state=${encodeURIComponent(started.state)}`,
		{ method: "GET", headers: { Cookie: `__Host-velve_oauth_state=${started.pointer}` } },
	);
}

function sessionCookieOf(answer: Response): string | undefined {
	return answer.headers
		.getSetCookie()
		.find(
			(header) =>
				header.startsWith(`${DEFAULT_COOKIE_NAMES.session}=`) &&
				!header.startsWith(`${DEFAULT_COOKIE_NAMES.session}=;`),
		);
}

describe("two sign-ups through one new provider identity at the same time", () => {
	it("signs the losing callback in as a sign-in without a race does", async () => {
		const winnerFlow = await startFlow(first);
		const loserFlow = await startFlow(second);
		const pidOfSecond = await backendPidOf(secondConnection);

		const reachedAfterTheInsert = held.holdBefore(AFTER_THE_ACCOUNT_INSERT);
		const winning = first(callbackFor(winnerFlow));
		await reachedAfterTheInsert;
		const losing = second(callbackFor(loserFlow));
		await waitUntilWaitingForALock(observer, pidOfSecond, () => held.statements.join("\n"));
		held.release();

		const [won, lost] = await Promise.all([winning, losing]);
		const withoutARace = await second(callbackFor(await startFlow(second)));

		expect(won.status).toBe(302);
		expect(withoutARace.status).toBe(302);
		expect(lost.status).toBe(withoutARace.status);
		expect(sessionCookieOf(lost)).toBeDefined();
	});
});
