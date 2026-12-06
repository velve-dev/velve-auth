import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeStepAt, totpCodeForStep } from "../src/core/factor/totp/index.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { createTestClock, type TestClock } from "../src/testing/index.js";
import { confirmAddressOf, type MountedAuth, mountAuth, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";
import { secretBytesOfBase32 } from "./totp-fixtures.js";
import { createVirtualAuthenticator, type VirtualAuthenticator } from "./webauthn-simulator.js";

/**
 * Every change of an account's ways in made from a session ends every other session of the
 * account and answers with a fresh session for the caller, and a session that proved no second
 * factor changes nothing on an account that has one. A session opened with a factor the owner
 * then removes, or with the password alone before the owner enrolled a second factor, must not
 * stand once the change is made.
 */

const PASSWORD = "correct-horse-battery-staple";
const RELYING_PARTY_ID = "app.example.com";
const ONE_TOTP_STEP = 30_000;

let mounted: MountedAuth;
let clock: TestClock;
let accounts = 0;

beforeAll(async () => {
	clock = createTestClock();
	mounted = await mountAuth("factorchangesessions", {
		clock,
		webauthn: {
			relyingPartyId: RELYING_PARTY_ID,
			relyingPartyName: "Velve Auth tests",
			origins: [TEST_ORIGIN],
			userVerification: "required",
		},
		rateLimit: {
			perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
			perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
		},
	});
}, 120_000);

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

function cookieIn(answer: Response, name: string): string | null {
	for (const header of answer.headers.getSetCookie()) {
		const pair = header.split(";")[0] ?? "";
		const separator = pair.indexOf("=");
		if (pair.slice(0, separator) === name) {
			const value = pair.slice(separator + 1);
			return value === "" ? null : value;
		}
	}
	return null;
}

function sessionOf(answer: Response): string {
	const token = cookieIn(answer, DEFAULT_COOKIE_NAMES.session);
	if (token === null) {
		throw new Error(`the answer (${answer.status}) wrote no session cookie`);
	}
	return token;
}

const withSession = (token: string) => ({ Cookie: `${DEFAULT_COOKIE_NAMES.session}=${token}` });
const withPending = (token: string) => ({ Cookie: `${DEFAULT_COOKIE_NAMES.pending}=${token}` });
const codeNow = (secret: string) =>
	totpCodeForStep(secretBytesOfBase32(secret), timeStepAt(clock.now()));

async function isSignedIn(token: string): Promise<boolean> {
	const answer = await mounted.handler(
		new Request("https://api.example.com/session", {
			headers: { Origin: TEST_ORIGIN, ...withSession(token) },
		}),
	);
	return answer.status === 200 && (await answer.json()) !== null;
}

async function errorCodeOf(answer: Response): Promise<string | undefined> {
	const body = (await answer.clone().json()) as { error?: { code?: string } } | null;
	return body?.error?.code;
}

async function confirmedAccount(): Promise<{ email: string; userId: string; session: string }> {
	accounts += 1;
	const email = `factorchange${accounts}@example.com`;
	const answer = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	const { user } = (await answer.json()) as { user: { id: string } };
	await confirmAddressOf(mounted, email);
	return { email, userId: user.id, session: sessionOf(answer) };
}

async function passwordSession(email: string): Promise<string> {
	return sessionOf(
		await mounted.handler(postTo("/sign-in/password", { email, password: PASSWORD })),
	);
}

/** enrols TOTP and answers the secret with the session that replaced the enrolling one */
async function enrolTotp(session: string): Promise<{ secret: string; session: string }> {
	const started = await mounted.handler(
		postTo("/factor/totp/enroll/start", {}, withSession(session)),
	);
	const { secretBase32 } = (await started.json()) as { secretBase32: string };
	const finished = await mounted.handler(
		postTo("/factor/totp/enroll/finish", { code: codeNow(secretBase32) }, withSession(session)),
	);
	expect(finished.status, await finished.clone().text()).toBe(200);
	clock.advanceBy(2 * ONE_TOTP_STEP);
	return { secret: secretBase32, session: sessionOf(finished) };
}

async function totpSession(email: string, secret: string): Promise<string> {
	const first = await mounted.handler(postTo("/sign-in/password", { email, password: PASSWORD }));
	const pending = cookieIn(first, DEFAULT_COOKIE_NAMES.pending);
	if (pending === null) {
		throw new Error("the password sign-in asked for no second factor");
	}
	const verified = await mounted.handler(
		postTo("/factor/totp/verify", { code: codeNow(secret) }, withPending(pending)),
	);
	clock.advanceBy(2 * ONE_TOTP_STEP);
	return sessionOf(verified);
}

async function registerPasskey(
	session: string,
): Promise<{ authenticator: VirtualAuthenticator; credentialId: string; session: string }> {
	const authenticator = await createVirtualAuthenticator({
		relyingPartyId: RELYING_PARTY_ID,
		origin: TEST_ORIGIN,
		flags: { userVerified: true, backupEligible: false, backupState: false },
	});
	const started = await mounted.handler(
		postTo("/factor/webauthn/register/start", {}, withSession(session)),
	);
	const { challengeToken } = (await started.json()) as { challengeToken: string };
	const finished = await mounted.handler(
		postTo(
			"/factor/webauthn/register/finish",
			{
				challengeToken,
				response: await authenticator.attest({ challenge: challengeToken }),
				label: "key",
			},
			withSession(session),
		),
	);
	expect(finished.status, await finished.clone().text()).toBe(200);
	const { credential } = (await finished.json()) as { credential: { id: string } };
	return { authenticator, credentialId: credential.id, session: sessionOf(finished) };
}

async function passkeySession(authenticator: VirtualAuthenticator): Promise<string> {
	const started = await mounted.handler(postTo("/sign-in/passkey/start", {}));
	const { challengeToken } = (await started.json()) as { challengeToken: string };
	const finished = await mounted.handler(
		postTo("/sign-in/passkey/finish", {
			challengeToken,
			response: await authenticator.assert({ challenge: challengeToken }),
		}),
	);
	return sessionOf(finished);
}

describe("a change of the account's ways in replaces the caller's session and ends the others (S-FIX-9)", () => {
	it("enrolling TOTP ends a password-only session and answers with a new session for the caller", async () => {
		const account = await confirmedAccount();
		const before = await passwordSession(account.email);

		const enrolled = await enrolTotp(account.session);

		expect(enrolled.session).not.toBe(account.session);
		expect(await isSignedIn(enrolled.session)).toBe(true);
		expect(await isSignedIn(account.session)).toBe(false);
		expect(await isSignedIn(before)).toBe(false);
	});

	it("removing TOTP ends every other session, the one signed in with it included", async () => {
		const account = await confirmedAccount();
		const { secret, session: enrolling } = await enrolTotp(account.session);
		const other = await totpSession(account.email, secret);
		const remover = await totpSession(account.email, secret);

		const removed = await mounted.handler(
			postTo("/factor/totp/remove", { code: codeNow(secret) }, withSession(remover)),
		);

		expect(removed.status, await removed.clone().text()).toBe(200);
		const replacement = sessionOf(removed);
		const body = (await removed.json()) as { revokedOtherSessionsCount: number };
		expect(body.revokedOtherSessionsCount).toBe(2);
		expect(await isSignedIn(enrolling)).toBe(false);
		expect(await isSignedIn(other)).toBe(false);
		expect(await isSignedIn(remover)).toBe(false);
		expect(await isSignedIn(replacement)).toBe(true);
	});

	it("removing a passkey ends the session that passkey signed in", async () => {
		const account = await confirmedAccount();
		const registered = await registerPasskey(account.session);
		const holder = await passkeySession(registered.authenticator);
		expect(await isSignedIn(holder)).toBe(true);

		const removed = await mounted.handler(
			postTo(
				"/factor/webauthn/remove",
				{ credentialId: registered.credentialId },
				withSession(registered.session),
			),
		);

		expect(removed.status, await removed.clone().text()).toBe(200);
		expect(await isSignedIn(holder)).toBe(false);
		expect(await isSignedIn(sessionOf(removed))).toBe(true);
	});

	it("generating recovery codes ends every other session", async () => {
		const account = await confirmedAccount();
		const other = await passwordSession(account.email);

		const generated = await mounted.handler(
			postTo("/factor/recovery/generate", {}, withSession(account.session)),
		);

		expect(generated.status).toBe(200);
		const body = (await generated.json()) as { codes: readonly string[] };
		expect(body.codes.length).toBeGreaterThan(0);
		expect(await isSignedIn(sessionOf(generated))).toBe(true);
		expect(await isSignedIn(other)).toBe(false);
		expect(await isSignedIn(account.session)).toBe(false);
	});

	it("unlinking an identity ends every other session", async () => {
		const account = await confirmedAccount();
		const [row] = await mounted.connection.query<{ id: string }>(
			`INSERT INTO ${mounted.schema}.identity (user_id, provider, subject)
			 VALUES ($1, 'stubby', 'subject') RETURNING id`,
			[account.userId],
		);
		await mounted.reseal(account.userId);
		const other = await passwordSession(account.email);

		const unlinked = await mounted.handler(
			postTo("/identity/unlink", { identityId: row?.id }, withSession(account.session)),
		);

		expect(unlinked.status, await unlinked.clone().text()).toBe(200);
		expect(await isSignedIn(other)).toBe(false);
		expect(await isSignedIn(sessionOf(unlinked))).toBe(true);
	});
});

describe("a session that proved no second factor changes nothing on an account that has one (S-FIX-10)", () => {
	it("leaves a password-only session from before TOTP no way to replace the recovery codes", async () => {
		const account = await confirmedAccount();
		const passwordOnly = await passwordSession(account.email);
		const enrolled = await enrolTotp(account.session);
		const owners = await mounted.handler(
			postTo("/factor/recovery/generate", {}, withSession(enrolled.session)),
		);
		expect(owners.status).toBe(200);

		const generated = await mounted.handler(
			postTo("/factor/recovery/generate", {}, withSession(passwordOnly)),
		);

		expect(generated.status).toBe(401);
	});

	it("refuses the session of a recovery-code reset with freshness_required", async () => {
		const account = await confirmedAccount();
		const generated = await mounted.handler(
			postTo("/factor/recovery/generate", {}, withSession(account.session)),
		);
		const { codes } = (await generated.json()) as { codes: readonly string[] };
		//a reset with a code on an account whose only second factor is its codes signs in with the password
		const reset = await mounted.handler(
			postTo("/password/redeem-reset-with-recovery-code", {
				email: account.email,
				recoveryCode: codes[0],
				newPassword: "a new and long password",
			}),
		);
		const passwordOnly = sessionOf(reset);

		const regenerated = await mounted.handler(
			postTo("/factor/recovery/generate", {}, withSession(passwordOnly)),
		);
		const enrolment = await mounted.handler(
			postTo("/factor/totp/enroll/start", {}, withSession(passwordOnly)),
		);

		expect([regenerated.status, await errorCodeOf(regenerated)]).toStrictEqual([
			403,
			"freshness_required",
		]);
		expect([enrolment.status, await errorCodeOf(enrolment)]).toStrictEqual([
			403,
			"freshness_required",
		]);
		expect(await isSignedIn(passwordOnly)).toBe(true);
	});

	it("refuses a password-only session on an account that gained a passkey with freshness_required", async () => {
		const account = await confirmedAccount();
		//a passkey written beside the library, so the sign-up session proved nothing the account now has
		await mounted.connection.query(
			`INSERT INTO ${mounted.schema}.webauthn_credential
			 (user_id, credential_id, public_key, backup_eligible, backup_state, user_verified_at_registration, label)
			 VALUES ($1, $2, $3, false, false, true, 'a key')`,
			[account.userId, randomBytes(32), randomBytes(32)],
		);
		await mounted.reseal(account.userId);
		const passwordOnly = account.session;

		const regenerated = await mounted.handler(
			postTo("/factor/recovery/generate", {}, withSession(passwordOnly)),
		);
		const enrolment = await mounted.handler(
			postTo("/factor/totp/enroll/start", {}, withSession(passwordOnly)),
		);

		expect([regenerated.status, await errorCodeOf(regenerated)]).toStrictEqual([
			403,
			"freshness_required",
		]);
		expect([enrolment.status, await errorCodeOf(enrolment)]).toStrictEqual([
			403,
			"freshness_required",
		]);
		expect(await isSignedIn(passwordOnly)).toBe(true);
	});
});
