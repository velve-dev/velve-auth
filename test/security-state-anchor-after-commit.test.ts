import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { EmailMessage } from "../src/core/auth/config.js";
import type { Driver } from "../src/core/db/driver.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { toWebHandler } from "../src/core/http/web-handler.js";
import type { SecurityStateAlarm } from "../src/core/security-state/alarm.js";
import { createVelveAuth, type SecurityStateSealedEvent } from "../src/index.js";
import { configFor, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema, openMigratedSchema } from "./db-fixtures.js";
import { openTestConnection, type TestConnection } from "./db-postgres-connection.js";
import { postTo } from "./flows-fixtures.js";
import { codeCarrying, createStubProvider, oauthConfigFor } from "./oauth-provider.js";
import { drawTestPassword } from "./password-fixtures.js";
import { memoryAnchor } from "./security-state-administration-fixtures.js";
import { testKeyProvider } from "./totp-fixtures.js";

//recordSeal must be called after the new seal has committed and never before (S-INTEG-6)

const PASSWORD = drawTestPassword();
const NEW_PASSWORD = drawTestPassword();

let connection: TestConnection;
let observer: TestConnection;
let schema: string;

beforeAll(async () => {
	({ connection, schema } = await openMigratedSchema("anchor_after_commit"));
	observer = await openTestConnection();
}, 60_000);

afterAll(async () => {
	await observer.close();
	await dropSchema(connection, schema);
	await connection.close();
});

type CommitMode = "normal" | "delayed" | "fails";

function controlledDriver(inner: Driver, mode: { current: CommitMode }): Driver {
	return {
		query: (sql, params) => inner.query(sql, params),
		transaction: (fn) =>
			inner.transaction(async (tx) => {
				const result = await fn(tx);
				if (mode.current === "delayed") {
					await new Promise((resolve) => setTimeout(resolve, 300));
				}
				if (mode.current === "fails") {
					throw new Error("the commit did not happen");
				}
				return result;
			}),
	};
}

async function committedVersionOf(userId: string): Promise<number> {
	const [row] = await observer.query<{ version: string }>(
		`SELECT version::text AS version FROM ${schema}.security_state WHERE user_id = $1`,
		[userId],
	);
	return Number(row?.version);
}

function mount() {
	const mode = { current: "normal" as CommitMode };
	const anchor = memoryAnchor();
	const seenAtRecord: { event: SecurityStateSealedEvent; committed: Promise<number> }[] = [];
	const recordSeal = anchor.anchor.recordSeal.bind(anchor.anchor);
	const messages: EmailMessage[] = [];
	const alarms: SecurityStateAlarm[] = [];
	const auth = createVelveAuth(
		configFor({
			database: controlledDriver(connection, mode),
			schema,
			keys: testKeyProvider(),
			email: {
				send: (message) => {
					messages.push(message);
					return Promise.resolve();
				},
			},
			plugins: [
				{
					id: "anchor",
					securityStateAnchor: {
						recordSeal: (event, context) => {
							seenAtRecord.push({ event, committed: committedVersionOf(event.userId) });
							return recordSeal(event, context);
						},
						minimumVersion: anchor.anchor.minimumVersion.bind(anchor.anchor),
					},
				},
			],
			securityState: { sealing: "required", alarm: (alarm) => alarms.push(alarm) },
			rateLimit: {
				perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
				perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
			},
		}),
	);
	return {
		auth,
		handler: toWebHandler(auth, { connectionAddress: () => "192.0.2.1" }),
		mode,
		seenAtRecord,
		messages,
		alarms,
	};
}

async function settled(): Promise<void> {
	await new Promise((resolve) => setTimeout(resolve, 50));
}

describe("a reset redeemed inside the redemption's own transaction", () => {
	it("tells the anchor its seal only once that seal is the committed one", async () => {
		const mounted = mount();
		const email = `${randomBytes(6).toString("hex")}@example.com`;
		const signedUp = await mounted.auth.signUp.withPassword({
			ipAddress: "192.0.2.1",
			email,
			password: PASSWORD,
			origin: TEST_ORIGIN,
		});
		await settled();
		await mounted.handler(postTo("/password/request-reset", { email }));
		const token = (mounted.messages.at(-1) as { token: string }).token;
		mounted.seenAtRecord.length = 0;
		mounted.mode.current = "delayed";
		const response = await mounted.handler(
			postTo("/password/redeem-reset", { token, newPassword: NEW_PASSWORD }),
		);
		mounted.mode.current = "normal";
		expect(response.status).toBe(200);
		const record = mounted.seenAtRecord.find((seen) => seen.event.userId === signedUp.user.id);
		expect(record, "the anchor learned the reset's seal").toBeDefined();
		expect(
			await record?.committed,
			"the version stored and committed when recordSeal was called",
		).toBe(record?.event.version);
	});

	it("does not lock a legitimate user out when the redemption's commit fails", async () => {
		const mounted = mount();
		const email = `${randomBytes(6).toString("hex")}@example.com`;
		const signedUp = await mounted.auth.signUp.withPassword({
			ipAddress: "192.0.2.1",
			email,
			password: PASSWORD,
			origin: TEST_ORIGIN,
		});
		await settled();
		await mounted.handler(postTo("/password/request-reset", { email }));
		const token = (mounted.messages.at(-1) as { token: string }).token;
		mounted.mode.current = "fails";
		await mounted.handler(postTo("/password/redeem-reset", { token, newPassword: NEW_PASSWORD }));
		mounted.mode.current = "normal";
		await settled();

		let status: string;
		try {
			status = (
				await mounted.auth.signIn.password({
					ipAddress: "192.0.2.1",
					email,
					password: PASSWORD,
					origin: TEST_ORIGIN,
				})
			).status;
		} catch (error) {
			status = (error as { code?: string }).code ?? "thrown";
		}
		await settled();
		expect(
			mounted.alarms.filter((alarm) => alarm.userId === signedUp.user.id).map((a) => a.reason),
		).toStrictEqual([]);
		expect(status, "the old password still signs in after a reset that never committed").toBe(
			"signed_in",
		);
	});
});

describe("an account an OAuth sign-in creates", () => {
	it("tells the anchor its first seal once the sign-in's transaction committed", async () => {
		const provider = await createStubProvider({
			claims: {
				sub: "anchor-first-seal",
				email: "first-seal@provider.example",
				email_verified: true,
			},
		});
		const anchor = memoryAnchor();
		const handler = toWebHandler(
			createVelveAuth(
				configFor({
					database: connection,
					schema,
					keys: testKeyProvider(),
					oauth: oauthConfigFor({ openIdConnect: false }),
					fetch: provider.fetch,
					plugins: [{ id: "anchor", securityStateAnchor: anchor.anchor }],
					securityState: { sealing: "required" },
					rateLimit: {
						perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
						perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
					},
				}),
			),
			{ connectionAddress: () => "192.0.2.1" },
		);
		const started = await handler(postTo("/sign-in/oauth/start", { provider: "stubby" }));
		const body = (await started.json()) as {
			authorizationUrl: string;
			stateCookie: { value: string };
		};
		const state = new URL(body.authorizationUrl).searchParams.get("state") ?? "";
		const answer = await handler(
			new Request(
				`https://api.example.com/sign-in/oauth/callback/stubby?code=${codeCarrying(null)}&state=${encodeURIComponent(state)}`,
				{ headers: { Cookie: `${DEFAULT_COOKIE_NAMES.oauthState}=${body.stateCookie.value}` } },
			),
		);
		expect(answer.status).toBeLessThan(400);
		const [owner] = await observer.query<{ user_id: string }>(
			`SELECT user_id FROM ${schema}.identity WHERE subject = $1`,
			["anchor-first-seal"],
		);
		await settled();

		expect(
			anchor.recorded
				.filter((event) => event.userId === owner?.user_id)
				.map((event) => event.version),
		).toStrictEqual([1]);
	});
});

describe("the anchor's place on a consuming path: after the consumption, before the account lock (S-INTEG-6)", () => {
	async function lockIsFree(userId: string): Promise<boolean> {
		const probe = await openTestConnection();
		try {
			await probe.query("BEGIN", []);
			return await probe
				.query(`SELECT 1 FROM ${schema}.user WHERE id = $1 FOR NO KEY UPDATE NOWAIT`, [userId])
				.then(() => true)
				.catch(() => false);
		} finally {
			await probe.query("ROLLBACK", []).catch(() => undefined);
			await probe.close();
		}
	}

	it("asks the anchor about a reset's account before the account is locked", async () => {
		const anchor = memoryAnchor();
		const messages: EmailMessage[] = [];
		const auth = createVelveAuth(
			configFor({
				database: connection,
				schema,
				keys: testKeyProvider(),
				email: {
					send: (message) => {
						messages.push(message);
						return Promise.resolve();
					},
				},
				plugins: [{ id: "anchor", securityStateAnchor: anchor.anchor }],
				securityState: { sealing: "required" },
				rateLimit: {
					perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
					perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
				},
			}),
		);
		const handler = toWebHandler(auth, { connectionAddress: () => "192.0.2.1" });
		const email = `${randomBytes(6).toString("hex")}@example.com`;
		const signedUp = await auth.signUp.withPassword({
			ipAddress: "192.0.2.1",
			email,
			password: PASSWORD,
			origin: TEST_ORIGIN,
		});
		await settled();
		await handler(postTo("/password/request-reset", { email }));
		const token = (messages.at(-1) as { token: string }).token;
		const seen: boolean[] = [];
		anchor.beforeNextAnswer(signedUp.user.id, async () => {
			seen.push(await lockIsFree(signedUp.user.id));
		});

		const answer = await handler(
			postTo("/password/redeem-reset", { token, newPassword: NEW_PASSWORD }),
		);

		expect(answer.status).toBe(200);
		expect(seen, "the account was not locked while the anchor answered").toStrictEqual([true]);
	});
});
