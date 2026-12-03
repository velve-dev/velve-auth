import { afterEach, describe, expect, it } from "vitest";
import type { EmailMessage } from "../src/core/auth/config.js";
import type { Driver } from "../src/core/db/driver.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { createVelveAuth } from "../src/index.js";
import { createTestClock } from "../src/testing/index.js";
import {
	configFor,
	confirmAddressOf,
	type MountedAuth,
	mountAuth,
	requestTo,
	testKeyProvider,
} from "./auth-fixtures.js";
import { dropSchema, type MigratedSchema, openMigratedSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";
import {
	countOf as countOnBench,
	generateCodes,
	newAuthenticator,
	openRecoveryBench,
	recoverTo,
	signUp as signUpOnBench,
} from "./passkey-recovery-fixtures.js";
import { enrolTotp, issuedCookieValue, totpCodeNow } from "./proof-fixtures.js";

/**
 * What the creator of an account at an unconfirmed address set in motion before the owner proved
 * the mailbox: a change link to a mailbox of his own, a request that resolved his session before
 * the confirmation committed. The first confirmation leaves him none of it, and a session the
 * confirmation replaces or a recovery that proves the mailbox count as that confirmation.
 */

const VICTIM = "victim@example.com";
const ATTACKER_MAILBOX = "attacker@example.net";
const ATTACKER_PASSWORD = "the attacker's own password";
const OWNER_PASSWORD = "the owner's own password";
const SESSION = DEFAULT_COOKIE_NAMES.session;

const mounted: MountedAuth[] = [];
const opened: MigratedSchema[] = [];

afterEach(async () => {
	for (const instance of mounted.splice(0)) {
		await dropSchema(instance.connection, instance.schema);
		await instance.connection.close();
	}
	for (const migrated of opened.splice(0)) {
		await dropSchema(migrated.connection, migrated.schema);
		await migrated.connection.close();
	}
});

function sessionCookieOf(answer: Response): string | null {
	for (const header of answer.headers.getSetCookie()) {
		const [pair = ""] = header.split(";");
		const separator = pair.indexOf("=");
		if (pair.slice(0, separator) === SESSION && pair.slice(separator + 1) !== "") {
			return pair;
		}
	}
	return null;
}

function requireSessionCookie(answer: Response): string {
	const cookie = sessionCookieOf(answer);
	if (cookie === null) {
		throw new Error(`the answer ${answer.status} carried no session cookie`);
	}
	return cookie;
}

function post(mount: MountedAuth, path: string, body: unknown, cookie?: string): Promise<Response> {
	return mount.handler(requestTo(path, { body, ...(cookie === undefined ? {} : { cookie }) }));
}

function lastTokenTo(
	messages: readonly EmailMessage[],
	kind: EmailMessage["kind"],
	to: string,
): string {
	const message = messages.filter((each) => each.kind === kind && each.to === to).at(-1);
	if (message === undefined || !("token" in message)) {
		throw new Error(`no ${kind} message with a token was sent to ${to}`);
	}
	return message.token;
}

async function accountOf(mount: Pick<MountedAuth, "connection" | "schema">, userId: string) {
	const [row] = await mount.connection.query<{ email: string; verified: boolean }>(
		`SELECT email, email_verified_at IS NOT NULL AS verified FROM ${mount.schema}.user WHERE id = $1`,
		[userId],
	);
	return row;
}

async function readsAnAccount(mount: MountedAuth, cookie: string): Promise<boolean> {
	const answer = await mount.handler(requestTo("/session", { method: "GET", cookie }));
	const body = (await answer.json()) as { session?: unknown } | null;
	return body !== null && body.session !== undefined;
}

describe("an address-change link the creator asked for before the first confirmation", () => {
	for (const proof of ["confirmation link", "mailed reset"] as const) {
		it(`is dead once the owner's ${proof} confirmed the address`, async () => {
			const mount = await mountAuth(`inflightchange${proof === "mailed reset" ? "r" : "c"}`);
			mounted.push(mount);
			const signedUp = await post(mount, "/sign-up", {
				email: VICTIM,
				password: ATTACKER_PASSWORD,
			});
			const { user } = (await signedUp.json()) as { user: { id: string } };
			const requested = await post(
				mount,
				"/email/request-change",
				{ newEmail: ATTACKER_MAILBOX },
				requireSessionCookie(signedUp),
			);
			expect(requested.status).toBe(204);
			const attackersChangeLink = lastTokenTo(
				mount.email.messages,
				"email_change",
				ATTACKER_MAILBOX,
			);

			if (proof === "confirmation link") {
				const confirmed = await post(mount, "/email/redeem-verification", {
					token: lastTokenTo(mount.email.messages, "email_verification", VICTIM),
				});
				expect(confirmed.status).toBe(200);
			} else {
				await post(mount, "/password/request-reset", { email: VICTIM });
				const reset = await post(mount, "/password/redeem-reset", {
					token: lastTokenTo(mount.email.messages, "password_reset", VICTIM),
					newPassword: OWNER_PASSWORD,
				});
				expect(((await reset.json()) as { status: string }).status).toBe("password_reset");
			}

			const redeemed = await post(mount, "/email/redeem-change", { token: attackersChangeLink });

			expect(redeemed.status).toBe(400);
			expect(await accountOf(mount, user.id)).toStrictEqual({ email: VICTIM, verified: true });
		});
	}
});

interface GatedMount {
	readonly migrated: MigratedSchema;
	readonly handler: (request: Request) => Promise<Response>;
	readonly sent: EmailMessage[];
	/** holds the next request at its first read of the account row or its first transaction */
	arm(): Promise<void>;
	release(): void;
}

async function gatedMount(prefix: string): Promise<GatedMount> {
	const migrated = await openMigratedSchema(prefix);
	opened.push(migrated);
	const sent: EmailMessage[] = [];
	let armed = false;
	let reached: () => void = () => undefined;
	let release: () => void = () => undefined;
	const waitIfArmed = async (): Promise<void> => {
		if (!armed) {
			return;
		}
		armed = false;
		const released = new Promise<void>((resolve) => {
			release = resolve;
		});
		reached();
		await released;
	};
	const gated: Driver = {
		async query(sql, params) {
			if (/SELECT u\.id, u\.created_at/.test(sql)) {
				await waitIfArmed();
			}
			return migrated.connection.query(sql, params);
		},
		async transaction(work) {
			await waitIfArmed();
			return migrated.connection.transaction(work);
		},
	};
	const auth = createVelveAuth(
		configFor({
			database: gated,
			schema: migrated.schema,
			keys: testKeyProvider(),
			email: {
				send: (message) => {
					sent.push(message);
					return Promise.resolve();
				},
			},
		}),
	);
	return {
		migrated,
		handler: toWebHandler(auth, { connectionAddress: () => "192.0.2.1" }),
		sent,
		arm: () =>
			new Promise<void>((resolve) => {
				armed = true;
				reached = resolve;
			}),
		release: () => {
			armed = false;
			release();
		},
	};
}

//the creator's request is held after its session resolved, the owner confirms, then it goes on
async function acrossTheOwnersConfirmation(
	mount: GatedMount,
	request: (cookie: string) => Promise<Response>,
): Promise<{ readonly confirmed: Response; readonly answer: Response }> {
	const signedUp = await mount.handler(
		postTo("/sign-up", { email: VICTIM, password: ATTACKER_PASSWORD }),
	);
	const held = mount.arm();
	const answering = request(requireSessionCookie(signedUp));
	//a refusal before any read or write ends the request before it reaches the gate
	await Promise.race([held, answering]);
	const confirmed = await mount.handler(
		postTo("/email/redeem-verification", {
			token: lastTokenTo(mount.sent, "email_verification", VICTIM),
		}),
	);
	mount.release();
	return { confirmed, answer: await answering };
}

describe("a request that resolved the creator's session before the first confirmation", () => {
	it("adds no recovery codes once the confirmation ended that session", async () => {
		const mount = await gatedMount("inflightaddition");

		const { confirmed, answer } = await acrossTheOwnersConfirmation(mount, (cookie) =>
			mount.handler(postTo("/factor/recovery/generate", {}, { Cookie: cookie })),
		);
		const [codes] = await mount.migrated.connection.query<{ total: number }>(
			`SELECT count(*)::int AS total FROM ${mount.migrated.schema}.recovery_code`,
			[],
		);

		expect(confirmed.status).toBe(200);
		expect(answer.status).toBe(401);
		expect(codes?.total).toBe(0);
	});

	it("mints no address-change link once the confirmation ended that session", async () => {
		const mount = await gatedMount("inflightchangerequest");

		const { confirmed, answer } = await acrossTheOwnersConfirmation(mount, (cookie) =>
			mount.handler(
				postTo("/email/request-change", { newEmail: ATTACKER_MAILBOX }, { Cookie: cookie }),
			),
		);
		const changeLinks = mount.sent.filter((message) => message.kind === "email_change");
		const [row] = await mount.migrated.connection.query<{ email: string }>(
			`SELECT email FROM ${mount.migrated.schema}.user`,
			[],
		);

		expect(confirmed.status).toBe(200);
		expect(answer.status).toBe(401);
		expect(changeLinks).toStrictEqual([]);
		expect(row?.email).toBe(VICTIM);
	});
});

describe("a confirmation link redeemed in a session of the account", () => {
	it("is undone as a whole when a plugin refuses the session that would replace it", async () => {
		let veto = false;
		const mount = await mountAuth("inflightveto", {
			plugins: [
				{
					id: "veto",
					hooks: {
						beforeSessionCreate: () =>
							veto ? Promise.reject(new Error("no new session")) : Promise.resolve(),
					},
				},
			],
		});
		mounted.push(mount);
		const connection = mount.connection;
		const signedUp = await post(mount, "/sign-up", { email: VICTIM, password: OWNER_PASSWORD });
		const cookie = sessionCookieOf(signedUp);
		const [row] = await connection.query<{ id: string }>(
			`SELECT id FROM ${mount.schema}.user WHERE email = $1`,
			[VICTIM],
		);

		veto = true;
		const confirmed = await post(
			mount,
			"/email/redeem-verification",
			{ token: lastTokenTo(mount.email.messages, "email_verification", VICTIM) },
			cookie ?? undefined,
		);

		expect(cookie).not.toBeNull();
		expect(confirmed.status).not.toBe(200);
		expect(await accountOf(mount, row?.id ?? "")).toStrictEqual({ email: VICTIM, verified: false });
		expect(await readsAnAccount(mount, cookie ?? "")).toBe(true);
	});
});

describe("a passkey recovery completed on an account whose address nobody confirmed", () => {
	it("confirms the address, so a later magic link keeps the recovered passkey", async () => {
		const bench = await openRecoveryBench("inflightrecovery");
		try {
			const account = await signUpOnBench(bench);
			const [code] = await generateCodes(bench, account);
			await bench.migrated.connection.query(
				`UPDATE ${bench.migrated.schema}.user SET email_verified_at = NULL WHERE id = $1`,
				[account.userId],
			);
			await bench.reseal(account.userId);
			bench.waitingPeriod = 0;

			const finished = await recoverTo(bench, account, code ?? "", await newAuthenticator());
			await bench.handler(postTo("/sign-in/magic-link/request", { email: account.email }));
			const signedIn = await bench.handler(
				postTo("/sign-in/magic-link/redeem", {
					token: lastTokenTo(bench.sent, "magic_link", account.email),
				}),
			);

			expect(finished.status).toBe(200);
			expect(signedIn.status).toBe(200);
			expect((await accountOf(bench.migrated, account.userId))?.verified).toBe(true);
			expect(await countOnBench(bench, "webauthn_credential", account.userId)).toBe(1);
		} finally {
			await bench.close();
		}
	});
});

describe("a reset held back for a second factor on an account whose address nobody confirmed", () => {
	it("retires every link mailed before when its completion confirms the address", async () => {
		const clock = createTestClock(new Date());
		const mount = await mountAuth("inflightheldback", { clock });
		mounted.push(mount);
		const signedUp = await post(mount, "/sign-up", { email: VICTIM, password: OWNER_PASSWORD });
		await confirmAddressOf(mount, VICTIM);
		const { secretBase32: secret } = await enrolTotp(
			mount.handler,
			clock,
			requireSessionCookie(signedUp).split("=")[1] ?? "",
		);
		await post(mount, "/password/request-reset", { email: VICTIM });
		const heldBack = await post(mount, "/password/redeem-reset", {
			token: lastTokenTo(mount.email.messages, "password_reset", VICTIM),
			newPassword: "the owner's next password",
		});
		const pending = issuedCookieValue(heldBack, DEFAULT_COOKIE_NAMES.pending) ?? "";
		//a reset held back before the upgrade, on an account whose address was never confirmed
		const [row] = await mount.connection.query<{ id: string }>(
			`UPDATE ${mount.schema}.user SET email_verified_at = NULL WHERE email = $1 RETURNING id`,
			[VICTIM],
		);
		await mount.reseal(row?.id ?? "");
		await post(mount, "/sign-in/magic-link/request", { email: VICTIM });
		const olderLink = lastTokenTo(mount.email.messages, "magic_link", VICTIM);

		const completed = await mount.handler(
			requestTo("/factor/totp/verify", {
				body: { code: totpCodeNow(secret, clock) },
				cookie: `${DEFAULT_COOKIE_NAMES.pending}=${pending}`,
			}),
		);
		const redeemed = await post(mount, "/sign-in/magic-link/redeem", { token: olderLink });

		expect(completed.status).toBe(200);
		expect(await accountOf(mount, row?.id ?? "")).toStrictEqual({ email: VICTIM, verified: true });
		expect(redeemed.status).toBe(400);
	});
});
