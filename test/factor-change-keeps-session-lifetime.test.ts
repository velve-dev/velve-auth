import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeStepAt, totpCodeForStep } from "../src/core/factor/totp/index.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { confirmAddressOf, type MountedAuth, mountAuth, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";
import { secretBytesOfBase32 } from "./totp-fixtures.js";

/**
 * A change of the account's ways in replaces the caller's session with a new row. That row must not
 * restart the freshness window or the absolute deadline, or repeating a change would keep a session
 * fresh and alive for ever without a new sign-in. Only a change that verified a credential the
 * account already held, such as the current password, restarts the freshness window, and no change
 * moves the absolute deadline.
 *
 * The windows are seconds long so the test runs on the database clock both are measured on.
 */

const PASSWORD = "correct-horse-battery-staple";

let mounted: MountedAuth;
let accounts = 0;

beforeAll(async () => {
	mounted = await mountAuth("factorchangelifetime", {
		session: {
			idleTimeout: "6s",
			absoluteTimeout: "6s",
			idleWriteInterval: "1s",
			freshnessWindow: "3s",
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

function sessionOf(answer: Response): string {
	for (const header of answer.headers.getSetCookie()) {
		const pair = header.split(";")[0] ?? "";
		const separator = pair.indexOf("=");
		if (pair.slice(0, separator) === DEFAULT_COOKIE_NAMES.session) {
			return pair.slice(separator + 1);
		}
	}
	throw new Error(`the answer (${answer.status}) wrote no session cookie`);
}

const withSession = (token: string) => ({ Cookie: `${DEFAULT_COOKIE_NAMES.session}=${token}` });

function waitSeconds(seconds: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, seconds * 1000));
}

async function confirmedAccount(): Promise<string> {
	accounts += 1;
	const email = `lifetime${accounts}@example.com`;
	const answer = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	expect(answer.status).toBe(200);
	await confirmAddressOf(mounted, email);
	return sessionOf(answer);
}

/** a session signed in with a password the account held before, as the sign-up session wrote its own */
async function passwordHeldBeforeTheSignIn(): Promise<string> {
	accounts += 1;
	const email = `lifetime${accounts}@example.com`;
	const signedUp = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	expect(signedUp.status).toBe(200);
	await confirmAddressOf(mounted, email);
	await waitSeconds(0.1);
	return sessionOf(
		await mounted.handler(postTo("/sign-in/password", { email, password: PASSWORD })),
	);
}

/** enrols a TOTP secret of the session's own and removes it again with a later code of that secret */
async function enrolAndRemoveItsOwnTotp(session: string): Promise<string> {
	const started = await mounted.handler(
		postTo("/factor/totp/enroll/start", {}, withSession(session)),
	);
	const { secretBase32 } = (await started.json()) as { secretBase32: string };
	const codeAt = (stepsAhead: number) =>
		totpCodeForStep(secretBytesOfBase32(secretBase32), timeStepAt(new Date()) + stepsAhead);
	const enrolled = await mounted.handler(
		postTo("/factor/totp/enroll/finish", { code: codeAt(0) }, withSession(session)),
	);
	expect(enrolled.status, await enrolled.clone().text()).toBe(200);
	//the next step is inside the tolerance and not yet used
	const removed = await mounted.handler(
		postTo("/factor/totp/remove", { code: codeAt(1) }, withSession(sessionOf(enrolled))),
	);
	expect(removed.status, await removed.clone().text()).toBe(200);
	return sessionOf(removed);
}

async function errorCodeOf(answer: Response): Promise<string | undefined> {
	const body = (await answer.clone().json()) as { error?: { code?: string } } | null;
	return body?.error?.code;
}

async function isSignedIn(token: string): Promise<boolean> {
	const answer = await mounted.handler(
		new Request("https://api.example.com/session", {
			headers: { Origin: TEST_ORIGIN, ...withSession(token) },
		}),
	);
	return answer.status === 200 && (await answer.json()) !== null;
}

function generateCodes(token: string): Promise<Response> {
	return mounted.handler(postTo("/factor/recovery/generate", {}, withSession(token)));
}

describe("the session windows without a change of the ways in", () => {
	it("asks for a new sign-in once the sign-in is older than the freshness window", async () => {
		const signedIn = await confirmedAccount();
		await waitSeconds(4);

		const generated = await generateCodes(signedIn);

		expect([generated.status, await errorCodeOf(generated)]).toStrictEqual([
			403,
			"freshness_required",
		]);
	}, 30_000);

	it("ends a session used every second at its absolute deadline", async () => {
		const signedIn = await confirmedAccount();
		for (let second = 0; second < 7; second += 1) {
			await waitSeconds(1);
			await isSignedIn(signedIn);
		}

		expect(await isSignedIn(signedIn)).toBe(false);
	}, 30_000);
});

describe("a change that verified no credential the account held keeps the caller's session lifetime (E-3959)", () => {
	it("keeps counting freshness from the sign-in after generating recovery codes", async () => {
		const signedIn = await confirmedAccount();
		await waitSeconds(2);
		const generated = await generateCodes(signedIn);
		expect(generated.status).toBe(200);
		await waitSeconds(2);

		const again = await generateCodes(sessionOf(generated));

		expect([again.status, await errorCodeOf(again)]).toStrictEqual([403, "freshness_required"]);
	}, 30_000);

	it("keeps counting freshness from the sign-in after enrolling TOTP", async () => {
		const signedIn = await confirmedAccount();
		const started = await mounted.handler(
			postTo("/factor/totp/enroll/start", {}, withSession(signedIn)),
		);
		const { secretBase32 } = (await started.json()) as { secretBase32: string };
		await waitSeconds(2);
		const code = totpCodeForStep(secretBytesOfBase32(secretBase32), timeStepAt(new Date()));
		const enrolled = await mounted.handler(
			postTo("/factor/totp/enroll/finish", { code }, withSession(signedIn)),
		);
		expect(enrolled.status, await enrolled.clone().text()).toBe(200);
		await waitSeconds(2);

		const generated = await generateCodes(sessionOf(enrolled));

		expect([generated.status, await errorCodeOf(generated)]).toStrictEqual([
			403,
			"freshness_required",
		]);
	}, 30_000);

	it("ends the replacing session at the absolute deadline counted from the sign-in", async () => {
		let current = await confirmedAccount();
		//two changes inside the freshness window, the last one two seconds after the sign-in
		for (let round = 0; round < 2; round += 1) {
			await waitSeconds(1);
			const generated = await generateCodes(current);
			expect(generated.status).toBe(200);
			current = sessionOf(generated);
		}
		await waitSeconds(4.5);

		expect(await isSignedIn(current)).toBe(false);
	}, 30_000);
});

describe("a change that verified a password from before the sign-in restarts only the freshness window (E-3959)", () => {
	it("lets the replacing session make a change after the old sign-in went stale", async () => {
		const signedIn = await passwordHeldBeforeTheSignIn();
		await waitSeconds(2);
		const changed = await mounted.handler(
			postTo(
				"/password/change",
				{ currentPassword: PASSWORD, newPassword: "a second long password" },
				withSession(signedIn),
			),
		);
		expect(changed.status, await changed.clone().text()).toBe(200);
		await waitSeconds(2);

		const generated = await generateCodes(sessionOf(changed));

		expect(generated.status).toBe(200);
	}, 30_000);

	it("still ends the replacing session at the absolute deadline counted from the sign-in", async () => {
		const signedIn = await passwordHeldBeforeTheSignIn();
		await waitSeconds(2);
		const changed = await mounted.handler(
			postTo(
				"/password/change",
				{ currentPassword: PASSWORD, newPassword: "a second long password" },
				withSession(signedIn),
			),
		);
		expect(changed.status).toBe(200);
		await waitSeconds(4.5);

		expect(await isSignedIn(sessionOf(changed))).toBe(false);
	}, 30_000);
});

describe("a credential the session wrote itself restarts no freshness window (E-3959)", () => {
	it("keeps counting from the sign-in after removing a TOTP secret the session enrolled", async () => {
		const signedIn = await confirmedAccount();
		await waitSeconds(1.5);
		const removed = await enrolAndRemoveItsOwnTotp(signedIn);
		//over three seconds after the sign-in and two after the change
		await waitSeconds(2);

		const generated = await generateCodes(removed);

		expect([generated.status, await errorCodeOf(generated)]).toStrictEqual([
			403,
			"freshness_required",
		]);
	}, 30_000);

	it("keeps counting from the sign-in after changing a password the session set itself", async () => {
		accounts += 1;
		const email = `lifetime${accounts}@example.com`;
		const signedUp = await mounted.handler(postTo("/sign-up/passwordless", { email }));
		expect(signedUp.status, await signedUp.clone().text()).toBe(200);
		await confirmAddressOf(mounted, email);
		const set = await mounted.handler(
			postTo("/password/set", { newPassword: PASSWORD }, withSession(sessionOf(signedUp))),
		);
		expect(set.status, await set.clone().text()).toBe(200);
		await waitSeconds(1.5);
		const changed = await mounted.handler(
			postTo(
				"/password/change",
				{ currentPassword: PASSWORD, newPassword: "a second long password" },
				withSession(sessionOf(set)),
			),
		);
		expect(changed.status, await changed.clone().text()).toBe(200);
		//over three seconds after the sign-in and two after the change
		await waitSeconds(2);

		const generated = await generateCodes(sessionOf(changed));

		expect([generated.status, await errorCodeOf(generated)]).toStrictEqual([
			403,
			"freshness_required",
		]);
	}, 30_000);
});
