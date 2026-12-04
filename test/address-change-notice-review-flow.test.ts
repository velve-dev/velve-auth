import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { EmailMessage } from "../src/core/auth/config.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { VelveError } from "../src/core/http/error-map.js";
import { toWebHandler } from "../src/core/http/web-handler.js";
import type { EmailChangedEvent, VelvePlugin } from "../src/core/plugin/config.js";
import { createVelveAuth } from "../src/index.js";
import {
	configFor,
	createLogSink,
	type MountedAuth,
	mountAuth,
	testKeyProvider,
} from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { openTestConnection, type TestConnection } from "./db-postgres-connection.js";
import { normalisedAnswer, postTo } from "./flows-fixtures.js";
import { drawTestPassword } from "./password-fixtures.js";

/**
 * Review of S-LINK-8 against the requirement rather than against the writer's cases: the previous
 * address is the one the account had when the change committed, also when two changes race; no
 * redemption that commits nothing tells anybody, including an expired token and a redemption a
 * refusing plugin rolls back; the hook cannot alter what the caller is told; and a notice that
 * could not be sent is never lost without a trace.
 */

const PASSWORD = drawTestPassword();
const AN_INVENTED_TOKEN = "an-invented-token-that-was-never-minted";
const keys = testKeyProvider();
const log = createLogSink();

const sent: EmailMessage[] = [];
const heard: EmailChangedEvent[] = [];
let failTheNotice: Error | null = null;
let failTheHook: Error | null = null;
let refuseRevocation = false;
let mutateTheEvent = false;
let rewrite: { readonly refusal: unknown; readonly userIdAfter: string } | null = null;

async function send(message: EmailMessage): Promise<void> {
	if (message.kind === "email_change_notice" && failTheNotice !== null) {
		throw failTheNotice;
	}
	sent.push(message);
}

const listener: VelvePlugin = {
	id: "review_listener",
	errorCodes: ["review_listener.refused"],
	hooks: {
		afterEmailChange: async (event) => {
			heard.push({ ...event });
			if (mutateTheEvent) {
				try {
					(event as { userId: string }).userId = "00000000-0000-4000-8000-000000000000";
				} catch (refusal) {
					rewrite = { refusal, userIdAfter: event.userId };
					throw refusal;
				}
			}
			if (failTheHook !== null) {
				throw failTheHook;
			}
		},
		beforeSessionRevoke: async () => {
			if (refuseRevocation) {
				throw new Error("the listener refuses the revocation");
			}
		},
	},
};

const LIMITS = {
	perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
	perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
};

let mounted: MountedAuth;
let otherConnection: TestConnection;
let otherHandler: (request: Request) => Promise<Response>;

beforeAll(async () => {
	mounted = await mountAuth("acnreview", {
		keys,
		email: { send },
		plugins: [listener],
		rateLimit: LIMITS,
		log: log.write,
	});
	otherConnection = await openTestConnection();
	otherHandler = toWebHandler(
		createVelveAuth(
			configFor({
				database: otherConnection,
				schema: mounted.schema,
				keys,
				email: { send },
				plugins: [listener],
				rateLimit: LIMITS,
				log: log.write,
			}),
		),
		{ connectionAddress: () => "192.0.2.1" },
	);
}, 120_000);

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await Promise.all([mounted.connection.close(), otherConnection.close()]);
});

beforeEach(() => {
	sent.length = 0;
	heard.length = 0;
	failTheNotice = null;
	failTheHook = null;
	refuseRevocation = false;
	mutateTheEvent = false;
	rewrite = null;
});

function sessionCookieOf(answer: Response): Record<string, string> {
	for (const header of answer.headers.getSetCookie()) {
		const pair = header.split(";")[0] ?? "";
		if (pair.startsWith(`${DEFAULT_COOKIE_NAMES.session}=`)) {
			return { Cookie: pair };
		}
	}
	throw new Error("the answer carried no session cookie");
}

async function signUp(email: string): Promise<{ userId: string; session: Record<string, string> }> {
	const answer = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	expect(answer.status).toBe(200);
	const body = (await answer.json()) as { user: { id: string } };
	return { userId: body.user.id, session: sessionCookieOf(answer) };
}

async function requestChange(session: Record<string, string>, next: string): Promise<string> {
	const answer = await mounted.handler(
		postTo("/email/request-change", { newEmail: next }, session),
	);
	expect(answer.status).toBe(204);
	const mailed = sent.filter((each) => each.kind === "email_change" && each.to === next).at(-1);
	if (mailed === undefined || mailed.kind !== "email_change") {
		throw new Error(`no email_change was sent to ${next}`);
	}
	return mailed.token;
}

function redeemOn(
	handler: (request: Request) => Promise<Response>,
	token: string,
): Promise<Response> {
	return handler(postTo("/email/redeem-change", { token }));
}

function notices(): readonly EmailMessage[] {
	return sent.filter((each) => each.kind === "email_change_notice");
}

async function addressOf(userId: string): Promise<string | null> {
	const [row] = await mounted.connection.query<{ email: string | null }>(
		`SELECT email FROM ${mounted.schema}.user WHERE id = $1`,
		[userId],
	);
	return row?.email ?? null;
}

describe("a redemption that commits nothing tells nobody (S-LINK-8)", () => {
	it("an expired change token sends no notice, runs no hook and answers as an invented one", async () => {
		const { userId, session } = await signUp("expired@example.com");
		const token = await requestChange(session, "expired-new@example.com");
		await mounted.connection.query(
			`UPDATE ${mounted.schema}.one_time_token SET expires_at = now() - interval '1 minute'
			WHERE user_id = $1 AND purpose = 'email_change'`,
			[userId],
		);
		sent.length = 0;

		const expired = await normalisedAnswer(await redeemOn(mounted.handler, token));
		const invented = await normalisedAnswer(await redeemOn(mounted.handler, AN_INVENTED_TOKEN));

		expect(expired).toBe(invented);
		expect({ notices: notices().length, heard: heard.length }).toStrictEqual({
			notices: 0,
			heard: 0,
		});
		expect(await addressOf(userId)).toBe("expired@example.com");
	});

	it("a redemption a plugin rolls back sends no notice, runs no hook and keeps the address", async () => {
		const { userId, session } = await signUp("rolledback@example.com");
		const token = await requestChange(session, "rolledback-new@example.com");
		sent.length = 0;
		refuseRevocation = true;

		const answer = await redeemOn(mounted.handler, token);

		expect(answer.status).toBe(500);
		expect({ notices: notices().length, heard: heard.length }).toStrictEqual({
			notices: 0,
			heard: 0,
		});
		expect(await addressOf(userId)).toBe("rolledback@example.com");
	});

	it("a change token replaced by a later request sends no notice, and the live one sends one", async () => {
		const { userId, session } = await signUp("first@example.com");
		const replaced = await requestChange(session, "second@example.com");
		const live = await requestChange(session, "third@example.com");
		sent.length = 0;

		const stale = await redeemOn(mounted.handler, replaced);

		expect(stale.status).toBe(400);
		expect({ notices: notices().length, heard: heard.length }).toStrictEqual({
			notices: 0,
			heard: 0,
		});
		expect((await redeemOn(mounted.handler, live)).status).toBe(200);
		expect(notices()).toStrictEqual([
			{ kind: "email_change_notice", to: "first@example.com", userId },
		]);
		expect(heard).toStrictEqual([{ userId }]);
		expect(await addressOf(userId)).toBe("third@example.com");
	});
});

describe("the previous address is the one the change replaced, also under a race (S-LINK-8)", () => {
	it("a replaced and a live change token of one account redeemed at once notify the previous address once", async () => {
		for (let round = 0; round < 3; round += 1) {
			const origin = `race${round}@example.com`;
			const { userId, session } = await signUp(origin);
			const replaced = await requestChange(session, `race${round}-b@example.com`);
			const live = await requestChange(session, `race${round}-c@example.com`);
			sent.length = 0;
			heard.length = 0;

			const answers = await Promise.all([
				redeemOn(mounted.handler, replaced),
				redeemOn(otherHandler, live),
			]);

			expect(answers.map((answer) => answer.status)).toStrictEqual([400, 200]);
			expect(notices()).toStrictEqual([{ kind: "email_change_notice", to: origin, userId }]);
			expect(heard).toStrictEqual([{ userId }]);
			expect(await addressOf(userId)).toBe(`race${round}-c@example.com`);
		}
	});

	it("two accounts racing for one target address notify only the winner's previous address", async () => {
		const x = await signUp("racex@example.com");
		const y = await signUp("racey@example.com");
		const fromX = await requestChange(x.session, "contested@example.com");
		const fromY = await requestChange(y.session, "contested@example.com");
		sent.length = 0;

		const [ofX, ofY] = await Promise.all([
			redeemOn(mounted.handler, fromX),
			redeemOn(otherHandler, fromY),
		]);
		const statuses = [ofX.status, ofY.status].sort();
		const loser = ofX.status === 200 ? ofY : ofX;
		const winner = ofX.status === 200 ? x : y;

		expect(statuses).toStrictEqual([200, 400]);
		expect(await normalisedAnswer(loser)).toBe(
			await normalisedAnswer(await redeemOn(mounted.handler, AN_INVENTED_TOKEN)),
		);
		expect(notices()).toStrictEqual([
			{
				kind: "email_change_notice",
				to: winner === x ? "racex@example.com" : "racey@example.com",
				userId: winner.userId,
			},
		]);
		expect(heard).toStrictEqual([{ userId: winner.userId }]);
	});
});

describe("the notice and the hook carry nothing and change nothing (S-LINK-8)", () => {
	it("the notice has exactly three fields, none of them the new address or a secret", async () => {
		const { userId, session } = await signUp("fields@example.com");
		const token = await requestChange(session, "fields-new@example.com");
		sent.length = 0;

		await redeemOn(mounted.handler, token);

		const [notice] = notices();
		expect(Object.keys(notice ?? {}).sort()).toStrictEqual(["kind", "to", "userId"]);
		expect(notice).toStrictEqual({ kind: "email_change_notice", to: "fields@example.com", userId });
		const cookie = session.Cookie ?? "";
		const flat = JSON.stringify(notice);
		expect(flat).not.toContain("fields-new");
		expect(flat).not.toContain(token);
		expect(flat).not.toContain(cookie.slice(cookie.indexOf("=") + 1));
	});

	/**
	 * A hook gets a frozen copy of its event, so the write throws inside the hook. A throwing
	 * afterEmailChange is a failed answer like any other throwing hook, and the change it was told
	 * about has already committed: the account and the notice are the core's alone.
	 */
	it("a hook cannot rewrite its event, and the committed change and its notice stand", async () => {
		const { userId, session } = await signUp("mutate@example.com");
		const token = await requestChange(session, "mutate-new@example.com");
		mutateTheEvent = true;
		const before = log.lines.length;

		const answer = await redeemOn(mounted.handler, token);

		expect(rewrite?.refusal).toBeInstanceOf(TypeError);
		expect(rewrite?.userIdAfter).toBe(userId);
		expect(answer.status).toBe(500);
		expect(await normalisedAnswer(answer)).toContain("internal_error");
		expect(await addressOf(userId)).toBe("mutate-new@example.com");
		expect(notices()).toStrictEqual([
			{ kind: "email_change_notice", to: "mutate@example.com", userId },
		]);
		expect(heard).toStrictEqual([{ userId }]);
		expect(JSON.stringify(log.lines.slice(before))).toContain('"errorClass":"TypeError"');
	});
});

describe("a notice that could not be sent is never lost without a trace (S-LINK-8, E-3713)", () => {
	it("the send failure reaches the log when the hook fails as well", async () => {
		const { userId, session } = await signUp("bothfail@example.com");
		const token = await requestChange(session, "bothfail-new@example.com");
		failTheNotice = new Error("the notice mailer is down 7f3a");
		failTheHook = new Error("the listener is down 9c1e");
		const before = log.lines.length;

		const answer = await redeemOn(mounted.handler, token);

		expect(answer.status).toBe(500);
		expect(await addressOf(userId)).toBe("bothfail-new@example.com");
		const logged = JSON.stringify(log.lines.slice(before));
		expect(logged).toContain('"errorClass":"UnsentNoticeAndFailedHook"');
		expect(logged).not.toContain("the listener is down 9c1e");
		expect(logged).not.toContain("the notice mailer is down 7f3a");
	});

	it("both failing answers the same generic 500 as a failed notice alone, naming neither", async () => {
		const alone = await signUp("alone@example.com");
		const aloneToken = await requestChange(alone.session, "alone-new@example.com");
		failTheNotice = new Error("mailer text alone 2b8d before@example.com");
		const onlyTheNotice = await normalisedAnswer(await redeemOn(mounted.handler, aloneToken));

		const both = await signUp("both@example.com");
		const bothToken = await requestChange(both.session, "both-new@example.com");
		failTheHook = new Error("hook text 4e0a");
		const bothFailed = await normalisedAnswer(await redeemOn(mounted.handler, bothToken));

		expect(bothFailed).toBe(onlyTheNotice);
		for (const leaked of [
			"mailer text",
			"hook text",
			"AggregateError",
			"afterEmailChange",
			"both@",
		]) {
			expect(bothFailed).not.toContain(leaked);
		}
		expect(bothFailed).toContain("internal_error");
	});

	it("a hook refusing with its registered code still answers that code when the notice went out", async () => {
		const { session } = await signUp("coded@example.com");
		const token = await requestChange(session, "coded-new@example.com");
		failTheHook = new VelveError("review_listener.refused");

		const answer = await redeemOn(mounted.handler, token);
		const body = (await answer.json()) as { error: { code: string } };

		expect({ status: answer.status, code: body.error.code }).toStrictEqual({
			status: 400,
			code: "review_listener.refused",
		});
		expect(notices().map((each) => each.to)).toStrictEqual(["coded@example.com"]);
	});

	it("a hook refusing with its registered code while the notice failed answers 500 and logs both", async () => {
		const { userId, session } = await signUp("codedboth@example.com");
		const token = await requestChange(session, "codedboth-new@example.com");
		failTheNotice = new Error("mailer down 61c4");
		failTheHook = new VelveError("review_listener.refused");
		const before = log.lines.length;

		const answer = await redeemOn(mounted.handler, token);
		const body = (await answer.json()) as { error: { code: string } };

		expect({ status: answer.status, code: body.error.code }).toStrictEqual({
			status: 500,
			code: "internal_error",
		});
		expect(await addressOf(userId)).toBe("codedboth-new@example.com");
		const logged = log.lines.slice(before);
		expect(logged).toHaveLength(1);
		expect(JSON.stringify(logged)).toContain('"errorClass":"UnsentNoticeAndFailedHook"');
		expect(JSON.stringify(logged)).not.toContain("mailer down 61c4");
		expect(heard).toStrictEqual([{ userId }]);
	});

	it("the log line of both failing keeps the code a refusing hook threw", async () => {
		const { session } = await signUp("codelost@example.com");
		const token = await requestChange(session, "codelost-new@example.com");
		failTheNotice = new Error("mailer down 3e95");
		failTheHook = new VelveError("review_listener.refused");
		const before = log.lines.length;

		await redeemOn(mounted.handler, token);

		const logged = JSON.stringify(log.lines.slice(before));
		expect(logged).toContain('"errorCode":"review_listener.refused"');
		expect(logged).not.toContain("mailer down 3e95");
	});

	it("the direct server call throws the plain internal error and carries neither failure", async () => {
		const { userId, session } = await signUp("direct@example.com");
		const token = await requestChange(session, "direct-new@example.com");
		failTheNotice = new Error("mailer text direct 0d2f");
		failTheHook = new Error("hook text direct 5a7b");
		const before = log.lines.length;

		const thrown = await mounted.auth.email
			.redeemChange({ token, origin: "https://app.example.com" })
			.then(
				() => null,
				(failure: unknown) => failure,
			);

		expect(thrown).toBeInstanceOf(VelveError);
		expect((thrown as VelveError).code).toBe("internal_error");
		expect(thrown).not.toBeInstanceOf(AggregateError);
		expect((thrown as Error).cause).toBeUndefined();
		const visible = `${(thrown as Error).message} ${JSON.stringify(thrown)}`;
		expect(visible).not.toContain("mailer text");
		expect(visible).not.toContain("hook text");
		expect(await addressOf(userId)).toBe("direct-new@example.com");
		const logged = JSON.stringify(log.lines.slice(before));
		expect(logged).toContain('"errorClass":"UnsentNoticeAndFailedHook"');
		expect(logged).not.toContain("mailer text direct 0d2f");
		expect(logged).not.toContain("hook text direct 5a7b");
	});
});
