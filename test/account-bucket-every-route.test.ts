import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	type IdentityMode,
	identityModeMigration,
} from "../src/core/db/migrations/identity-mode.js";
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

const EVERY_IDENTITY_MODE = Object.keys({
	email: true,
	username: true,
	username_email: true,
} satisfies Record<IdentityMode, true>) as IdentityMode[];

let fresh = 0;
function unused(): { email: string; username: string } {
	fresh += 1;
	return { email: `unused-${fresh}@example.com`, username: `unused${fresh}` };
}

/** the sign-up fields a mode takes of an account */
function signUpFields(
	mode: IdentityMode,
	account: { email: string; username: string },
): Record<string, string> {
	if (mode === "email") {
		return { email: account.email };
	}
	return mode === "username" ? { username: account.username } : { ...account };
}

/** the sign-in field a mode takes, naming the account by the form that mode resolves */
function lookupField(mode: IdentityMode, identifier: string): Record<string, string> {
	if (mode === "email") {
		return { email: identifier };
	}
	return mode === "username" ? { username: identifier } : { emailOrUsername: identifier };
}

/** every route that declares an account limit in a mode, each with the paths its handler can take */
function scenarios(mode: IdentityMode): Readonly<Record<string, readonly Scenario[]>> {
	const known = lookupField(mode, mode === "email" ? HOLDER.email : HOLDER.username);
	const unknown = lookupField(mode, mode === "username" ? "nobody" : "nobody@example.com");
	const malformed =
		mode === "username"
			? { username: "no spaces allowed" }
			: { ...signUpFields(mode, unused()), email: "not an address" };
	const taken = signUpFields(mode, HOLDER);
	const takenUsername =
		mode === "username_email" ? { email: unused().email, username: HOLDER.username } : taken;
	return {
		"signUp.withPassword": [
			as("nobody", "a free identifier", { ...signUpFields(mode, unused()), password: PASSWORD }),
			as("nobody", "a taken identifier", { ...taken, password: PASSWORD }),
			as("nobody", "a taken username", { ...takenUsername, password: PASSWORD }),
			as("nobody", "a short password", { ...signUpFields(mode, unused()), password: "x" }),
			as("nobody", "a malformed identifier", { ...malformed, password: PASSWORD }),
		],
		"signUp.withoutPassword": [
			as("nobody", "a free identifier", signUpFields(mode, unused())),
			as("nobody", "a taken identifier", taken),
			as("nobody", "a malformed identifier", malformed),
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

let mode: IdentityMode = "username_email";
let mounted: MountedAuth<IdentityMode>;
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
		postTo("/sign-in/password", {
			...lookupField(mode, mode === "email" ? HOLDER.email : HOLDER.username),
			password: PASSWORD,
		}),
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

async function mountedIn(identityMode: IdentityMode): Promise<void> {
	mode = identityMode;
	clock = createTestClock();
	mounted = await mountAuthInMode<IdentityMode>(
		`account_bucket_every_route_${identityMode}`,
		{ mode: identityMode },
		{
			clock,
			//mode username refuses to start without recovery codes, so every mode has them
			recoveryCodes: { count: 10, groupSize: 5 },
			webauthn: {
				relyingPartyId: "app.example.com",
				relyingPartyName: "Velve Auth tests",
				origins: [TEST_ORIGIN],
				userVerification: "required",
				//a passkey recovery begins at an address, so mode username serves none
				...(identityMode === "username" ? {} : { recovery: { waitingPeriodInSeconds: () => 0 } }),
			},
			rateLimit: {
				perIpAddress: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
				perAccount: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
			},
		},
	);
	//mountAuthInMode migrates the email mode's CHECK, so the schema takes this mode's instead
	await mounted.connection.query(
		`ALTER TABLE ${mounted.schema}.user DROP CONSTRAINT user_identity_mode`,
		[],
	);
	await mounted.connection.query(
		identityModeMigration(identityMode).sql.replaceAll("velve.", `${mounted.schema}.`),
		[],
	);
	for (const account of [HOLDER, { email: "other@example.com", username: "other" }]) {
		const signedUp = await mounted.handler(
			postTo("/sign-up", { ...signUpFields(mode, account), password: PASSWORD }),
		);
		expect(signedUp.status, await signedUp.clone().text()).toBe(200);
		const [row] = await mounted.connection.query<{ id: string }>(
			`UPDATE ${mounted.schema}.user SET email_verified_at = CASE WHEN email IS NULL THEN NULL ELSE now() END
			 WHERE email = $1 OR username = $2 RETURNING id`,
			[account.email, account.username],
		);
		await mounted.reseal(row?.id ?? "");
		if (account === HOLDER) {
			sessionToken = cookieValue(signedUp, DEFAULT_COOKIE_NAMES.session) ?? "";
		}
	}
	({ sessionToken } = await enrolTotp(mounted.handler, clock, sessionToken));
	//the setup sign-ups drew the availability bucket (E-3991); the scenarios start with it full
	await mounted.connection.query(`DELETE FROM ${mounted.schema}.rate_bucket`, []);
}

describe.each(EVERY_IDENTITY_MODE)(
	"the account bucket of every route that declares one in mode %s",
	(identityMode) => {
		beforeAll(() => mountedIn(identityMode), 120_000);

		afterAll(async () => {
			await dropSchema(mounted.connection, mounted.schema);
			await mounted.connection.close();
		});

		it("names every such route the widest configuration of the mode serves", () => {
			const served = new Set(mounted.auth.routes.map((route) => route.name));
			const declaring = mounted.auth.routes
				.filter((route) => route.rateLimit.perAccount !== "none")
				.map((route) => route.name)
				.sort();

			expect(declaring).toStrictEqual(
				Object.keys(scenarios(mode))
					.filter((name) => served.has(name))
					.sort(),
			);
		});

		it("is drawn on every path, so no answer is an internal error", async () => {
			const routes = new Map(mounted.auth.routes.map((route) => [route.name, route]));
			const answered: string[] = [];
			for (const [name, paths] of Object.entries(scenarios(mode))) {
				const route = routes.get(name);
				if (route === undefined) {
					continue;
				}
				for (const scenario of paths) {
					const before = mounted.log.lines.length;
					const answer = await mounted.handler(
						postTo(route.path, scenario.body, await cookieFor(scenario.caller)),
					);
					const unconsumed = mounted.log.lines
						.slice(before)
						.some((line) => line.message === UNCONSUMED);
					answered.push(
						`${name} with ${scenario.label}: ${answer.status}${unconsumed ? " UNCONSUMED" : ""}`,
					);
				}
			}

			expect(answered.length).toBeGreaterThan(10);
			expect(
				answered.filter((line) => / 500$| UNCONSUMED$/.test(line)),
				answered.join("\n"),
			).toStrictEqual([]);
		}, 120_000);
	},
);
