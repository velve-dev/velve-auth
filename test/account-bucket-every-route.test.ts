import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { createTestClock, type TestClock } from "../src/testing/index.js";
import { type MountedAuth, mountAuthInMode, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";
import { enrolTotp } from "./proof-fixtures.js";

//a route that declares an account limit must draw it on every path its handler takes (E-3990)

const PASSWORD = "correct-horse-battery-staple";
const HOLDER = { email: "holder@example.com", username: "holder" };
const WRONG_CODE = "000000";
const WRONG_RECOVERY_CODE = "aaaaa-bbbbb";
const UNCONSUMED = "route declares an account rate limit it never consumed";

type Caller = "nobody" | "session" | "pending" | "invented pending";

interface Scenario {
	readonly label: string;
	readonly caller: Caller;
	readonly body: Readonly<Record<string, unknown>>;
}

function as(caller: Caller, label: string, body: Readonly<Record<string, unknown>>): Scenario {
	return { label, caller, body };
}

let fresh = 0;
function unused(): { email: string; username: string } {
	fresh += 1;
	return { email: `unused-${fresh}@example.com`, username: `unused${fresh}` };
}

/** every route that declares an account limit, each with the paths its handler can take */
function scenarios(): Readonly<Record<string, readonly Scenario[]>> {
	const known = { emailOrUsername: HOLDER.username };
	const unknown = { emailOrUsername: "nobody@example.com" };
	return {
		"signUp.withPassword": [
			as("nobody", "a free address", { ...unused(), password: PASSWORD }),
			as("nobody", "a taken address", { ...HOLDER, password: PASSWORD }),
			as("nobody", "a taken username", {
				email: unused().email,
				username: HOLDER.username,
				password: PASSWORD,
			}),
			as("nobody", "a short password", { ...unused(), password: "x" }),
			as("nobody", "a malformed address", {
				email: "not an address",
				username: "x1",
				password: PASSWORD,
			}),
		],
		"signUp.withoutPassword": [
			as("nobody", "a free address", unused()),
			as("nobody", "a taken address", HOLDER),
			as("nobody", "a malformed address", { email: "not an address", username: "x2" }),
		],
		"signIn.password": [
			as("nobody", "an unknown account", { ...unknown, password: PASSWORD }),
			as("nobody", "a wrong password", { ...known, password: "a wrong password" }),
			as("nobody", "a short password", { ...known, password: "x" }),
			as("nobody", "the right password", { ...known, password: PASSWORD }),
		],
		"signIn.magicLink.request": [
			as("nobody", "an unknown address", { email: "nobody@example.com" }),
			as("nobody", "a known address", { email: HOLDER.email }),
			as("nobody", "a malformed address", { email: "not an address" }),
		],
		"password.requestReset": [
			as("nobody", "an unknown address", { email: "nobody@example.com" }),
			as("nobody", "a known address", { email: HOLDER.email }),
			as("nobody", "a malformed address", { email: "not an address" }),
		],
		"password.redeemResetWithRecoveryCode": [
			as("nobody", "an unknown account", {
				...unknown,
				recoveryCode: WRONG_RECOVERY_CODE,
				newPassword: PASSWORD,
			}),
			as("nobody", "a wrong code", {
				...known,
				recoveryCode: WRONG_RECOVERY_CODE,
				newPassword: PASSWORD,
			}),
			as("nobody", "a short password", {
				...known,
				recoveryCode: WRONG_RECOVERY_CODE,
				newPassword: "x",
			}),
		],
		"passkeyRecovery.request": [
			as("nobody", "an unknown address", { email: "nobody@example.com" }),
			as("nobody", "a known address", { email: HOLDER.email }),
			as("nobody", "a malformed address", { email: "not an address" }),
		],
		"passkeyRecovery.start": [
			as("nobody", "an invented link", {
				token: "invented-token-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				recoveryCode: WRONG_RECOVERY_CODE,
			}),
		],
		"username.change": [
			as("nobody", "no session", { newUsername: "renamed" }),
			as("session", "a taken name", { newUsername: "other" }),
			as("session", "an invalid name", { newUsername: "no spaces allowed" }),
			as("session", "a free name", { newUsername: HOLDER.username }),
		],
		"email.requestVerification": [
			as("nobody", "no session", {}),
			as("session", "a confirmed address", {}),
		],
		"email.requestChange": [
			as("nobody", "no session", { newEmail: "moved@example.com" }),
			as("session", "a free address", { newEmail: "moved@example.com" }),
			as("session", "a malformed address", { newEmail: "not an address" }),
			as("session", "the same address", { newEmail: HOLDER.email }),
		],
		"password.set": [
			as("nobody", "no session", { newPassword: PASSWORD }),
			as("session", "an account that has one", { newPassword: PASSWORD }),
			as("session", "a short password", { newPassword: "x" }),
		],
		"password.change": [
			as("nobody", "no session", { currentPassword: PASSWORD, newPassword: `${PASSWORD}!` }),
			as("session", "a wrong current password", {
				currentPassword: "a wrong password",
				newPassword: `${PASSWORD}!`,
			}),
			as("session", "a short new password", { currentPassword: PASSWORD, newPassword: "x" }),
		],
		"factor.totp.enroll.finish": [
			as("nobody", "no session", { code: WRONG_CODE }),
			as("session", "no enrolment started", { code: WRONG_CODE }),
		],
		"factor.totp.remove": [
			as("nobody", "no session", { code: WRONG_CODE }),
			as("session", "a wrong code", { code: WRONG_CODE }),
		],
		"factor.totp.verify": [
			as("nobody", "no pending sign-in", { code: WRONG_CODE }),
			as("invented pending", "an invented pending sign-in", { code: WRONG_CODE }),
			as("pending", "a wrong code", { code: WRONG_CODE }),
		],
		"factor.recovery.verify": [
			as("nobody", "no pending sign-in", { code: WRONG_RECOVERY_CODE }),
			as("invented pending", "an invented pending sign-in", { code: WRONG_RECOVERY_CODE }),
			as("pending", "a wrong code", { code: WRONG_RECOVERY_CODE }),
		],
		"factor.webauthn.authenticate.finish": [
			as("nobody", "no pending sign-in", { challengeToken: "invented", response: {} }),
			as("invented pending", "an invented pending sign-in", {
				challengeToken: "invented",
				response: {},
			}),
			as("pending", "an invented challenge", { challengeToken: "invented", response: {} }),
		],
	};
}

let mounted: MountedAuth<"username_email">;
let clock: TestClock;
let sessionToken = "";

function cookieValue(answer: Response, name: string): string | null {
	for (const header of answer.headers.getSetCookie()) {
		const pair = header.split(";")[0] ?? "";
		const separator = pair.indexOf("=");
		if (pair.slice(0, separator) === name) {
			return pair.slice(separator + 1);
		}
	}
	return null;
}

async function pendingSignIn(): Promise<string> {
	const answer = await mounted.handler(
		postTo("/sign-in/password", { emailOrUsername: HOLDER.username, password: PASSWORD }),
	);
	const pending = cookieValue(answer, DEFAULT_COOKIE_NAMES.pending);
	if (pending === null) {
		throw new Error(`the sign-in answered ${answer.status} without a pending sign-in`);
	}
	return pending;
}

async function cookieFor(caller: Caller): Promise<Record<string, string>> {
	switch (caller) {
		case "nobody":
			return {};
		case "session":
			return { Cookie: `${DEFAULT_COOKIE_NAMES.session}=${sessionToken}` };
		case "pending":
			return { Cookie: `${DEFAULT_COOKIE_NAMES.pending}=${await pendingSignIn()}` };
		case "invented pending":
			return {
				Cookie: `${DEFAULT_COOKIE_NAMES.pending}=invented-pending-AAAAAAAAAAAAAAAAAAAAAAAAAAAA`,
			};
	}
}

beforeAll(async () => {
	clock = createTestClock();
	mounted = await mountAuthInMode<"username_email">(
		"account_bucket_every_route",
		{ mode: "username_email" },
		{
			clock,
			webauthn: {
				relyingPartyId: "app.example.com",
				relyingPartyName: "Velve Auth tests",
				origins: [TEST_ORIGIN],
				userVerification: "required",
				recovery: { waitingPeriodInSeconds: () => 0 },
			},
			rateLimit: {
				perIpAddress: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
				perAccount: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
			},
		},
	);
	for (const account of [HOLDER, { email: "other@example.com", username: "other" }]) {
		const signedUp = await mounted.handler(postTo("/sign-up", { ...account, password: PASSWORD }));
		expect(signedUp.status, await signedUp.clone().text()).toBe(200);
		await mounted.connection.query(
			`UPDATE ${mounted.schema}.user SET email_verified_at = now() WHERE email = $1`,
			[account.email],
		);
		const [row] = await mounted.connection.query<{ id: string }>(
			`SELECT id FROM ${mounted.schema}.user WHERE email = $1`,
			[account.email],
		);
		await mounted.reseal(row?.id ?? "");
		if (account === HOLDER) {
			sessionToken = cookieValue(signedUp, DEFAULT_COOKIE_NAMES.session) ?? "";
		}
	}
	({ sessionToken } = await enrolTotp(mounted.handler, clock, sessionToken));
}, 120_000);

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

describe("the account bucket of every route that declares one", () => {
	it("names every such route the widest configuration serves", () => {
		const declaring = mounted.auth.routes
			.filter((route) => route.rateLimit.perAccount !== "none")
			.map((route) => route.name)
			.sort();

		expect(declaring).toStrictEqual(Object.keys(scenarios()).sort());
	});

	it("is drawn on every path, so no answer is an internal error", async () => {
		const routes = new Map(mounted.auth.routes.map((route) => [route.name, route]));
		const answered: string[] = [];
		for (const [name, paths] of Object.entries(scenarios())) {
			const route = routes.get(name);
			for (const scenario of paths) {
				const before = mounted.log.lines.length;
				const answer = await mounted.handler(
					postTo(route?.path ?? "", scenario.body, await cookieFor(scenario.caller)),
				);
				const unconsumed = mounted.log.lines
					.slice(before)
					.some((line) => line.message === UNCONSUMED);
				answered.push(
					`${name} with ${scenario.label}: ${answer.status}${unconsumed ? " UNCONSUMED" : ""}`,
				);
			}
		}

		expect(
			answered.filter((line) => / 500$| UNCONSUMED$/.test(line)),
			answered.join("\n"),
		).toStrictEqual([]);
	}, 120_000);
});
