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
 * A reset with a recovery code asks for what sign-in asks for. An account with a password and
 * TOTP signs in with the password and one of TOTP or a recovery code, so a code alone must not
 * replace the password and sign in: the reset is held back for TOTP or a passkey, as the mailed
 * reset is. Where the codes are the account's only second factor the reset goes through at once,
 * and its session holds only the password: the code is all it checked, so whoever learned one code
 * must not be able to replace the codes or add a factor and shut the owner out.
 */

const PASSWORD = "the owner's long password";
const NEW_PASSWORD = "the password chosen at the reset";
const ONE_TOTP_STEP = 30_000;
const RELYING_PARTY_ID = "app.example.com";

let mounted: MountedAuth;
let clock: TestClock;
let accounts = 0;

beforeAll(async () => {
	clock = createTestClock();
	mounted = await mountAuth("recoverycodereset2fa", {
		clock,
		recoveryCodes: { count: 10, groupSize: 5 },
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

const withSession = (token: string) => ({ Cookie: `${DEFAULT_COOKIE_NAMES.session}=${token}` });
const withPending = (token: string) => ({ Cookie: `${DEFAULT_COOKIE_NAMES.pending}=${token}` });
const codeNow = (secret: string) =>
	totpCodeForStep(secretBytesOfBase32(secret), timeStepAt(clock.now()));

async function account(
	withTotp: boolean,
	withPasskey = false,
): Promise<{
	email: string;
	secret: string | null;
	authenticator: VirtualAuthenticator | null;
	codes: readonly string[];
}> {
	accounts += 1;
	const email = `codereset${accounts}@example.com`;
	const signedUp = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	await confirmAddressOf(mounted, email);
	let session = cookieIn(signedUp, DEFAULT_COOKIE_NAMES.session) ?? "";
	let secret: string | null = null;
	if (withTotp) {
		const started = await mounted.handler(
			postTo("/factor/totp/enroll/start", {}, withSession(session)),
		);
		({ secretBase32: secret } = (await started.json()) as { secretBase32: string });
		const finished = await mounted.handler(
			postTo("/factor/totp/enroll/finish", { code: codeNow(secret) }, withSession(session)),
		);
		session = cookieIn(finished, DEFAULT_COOKIE_NAMES.session) ?? session;
		clock.advanceBy(2 * ONE_TOTP_STEP);
	}
	let authenticator: VirtualAuthenticator | null = null;
	if (withPasskey) {
		authenticator = await createVirtualAuthenticator({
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
		session = cookieIn(finished, DEFAULT_COOKIE_NAMES.session) ?? session;
	}
	const generated = await mounted.handler(
		postTo("/factor/recovery/generate", {}, withSession(session)),
	);
	expect(generated.status).toBe(200);
	const { codes } = (await generated.json()) as { codes: readonly string[] };
	return { email, secret, authenticator, codes };
}

function resetWith(email: string, recoveryCode: string | undefined): Promise<Response> {
	return mounted.handler(
		postTo("/password/redeem-reset-with-recovery-code", {
			email,
			recoveryCode,
			newPassword: NEW_PASSWORD,
		}),
	);
}

async function errorCodeOf(answer: Response): Promise<string | undefined> {
	const body = (await answer.clone().json()) as { error?: { code?: string } } | null;
	return body?.error?.code;
}

async function signsInWith(email: string, password: string): Promise<boolean> {
	const answer = await mounted.handler(postTo("/sign-in/password", { email, password }));
	return answer.status === 200;
}

describe("the reset with a recovery code on an account with TOTP (S-FIX-11)", () => {
	it("issues no session and writes no password for a recovery code alone", async () => {
		const owner = await account(true);

		const stolen = await resetWith(owner.email, owner.codes[0]);
		const body = (await stolen.json()) as { status: string };

		expect(stolen.status).toBe(200);
		expect(body.status).toBe("second_factor_required");
		expect(cookieIn(stolen, DEFAULT_COOKIE_NAMES.session)).toBeNull();
		expect(await signsInWith(owner.email, NEW_PASSWORD)).toBe(false);
		expect(await signsInWith(owner.email, PASSWORD)).toBe(true);
	});

	it("writes the new password and signs in once TOTP completes the held back reset", async () => {
		const owner = await account(true);
		const held = await resetWith(owner.email, owner.codes[0]);
		const pending = cookieIn(held, DEFAULT_COOKIE_NAMES.pending);
		if (pending === null || owner.secret === null) {
			throw new Error("the reset was not held back");
		}

		const completed = await mounted.handler(
			postTo("/factor/totp/verify", { code: codeNow(owner.secret) }, withPending(pending)),
		);
		const body = (await completed.json()) as { status: string; session: { factors: string[] } };

		expect(completed.status).toBe(200);
		expect(body.status).toBe("signed_in");
		expect(body.session.factors).toEqual(expect.arrayContaining(["password", "totp"]));
		expect(cookieIn(completed, DEFAULT_COOKIE_NAMES.session)).not.toBeNull();
		expect(await signsInWith(owner.email, NEW_PASSWORD)).toBe(true);
		expect(await signsInWith(owner.email, PASSWORD)).toBe(false);
	});

	it("does not take a second recovery code as the factor that completes it", async () => {
		const owner = await account(true);
		const held = await resetWith(owner.email, owner.codes[0]);
		const pending = cookieIn(held, DEFAULT_COOKIE_NAMES.pending);
		if (pending === null) {
			throw new Error("the reset was not held back");
		}
		const { pending: offered } = (await held.clone().json()) as {
			pending: { availableFactors: string[] };
		};

		const second = await mounted.handler(
			postTo("/factor/recovery/verify", { code: owner.codes[1] }, withPending(pending)),
		);

		expect(offered.availableFactors).toStrictEqual(["totp"]);
		expect(second.status).toBe(401);
		expect(cookieIn(second, DEFAULT_COOKIE_NAMES.session)).toBeNull();
		expect(await signsInWith(owner.email, NEW_PASSWORD)).toBe(false);
	});
});

describe("the reset with a recovery code on an account with a passkey (S-FIX-11)", () => {
	it("writes the new password and signs in once the passkey completes the held back reset", async () => {
		const owner = await account(false, true);
		const held = await resetWith(owner.email, owner.codes[0]);
		const pending = cookieIn(held, DEFAULT_COOKIE_NAMES.pending);
		if (pending === null || owner.authenticator === null) {
			throw new Error("the reset was not held back");
		}
		const { pending: offered } = (await held.clone().json()) as {
			pending: { availableFactors: string[] };
		};

		const started = await mounted.handler(
			postTo("/factor/webauthn/authenticate/start", {}, withPending(pending)),
		);
		const { challengeToken } = (await started.json()) as { challengeToken: string };
		const completed = await mounted.handler(
			postTo(
				"/factor/webauthn/authenticate/finish",
				{
					challengeToken,
					response: await owner.authenticator.assert({ challenge: challengeToken }),
				},
				withPending(pending),
			),
		);
		const body = (await completed.json()) as { status: string; session: { factors: string[] } };

		expect(offered.availableFactors).toStrictEqual(["webauthn"]);
		expect(completed.status).toBe(200);
		expect(body.status).toBe("signed_in");
		expect([...body.session.factors].sort()).toStrictEqual(["password", "recovery", "webauthn"]);
		expect(await signsInWith(owner.email, NEW_PASSWORD)).toBe(true);
		expect(await signsInWith(owner.email, PASSWORD)).toBe(false);
	});
});

describe("the reset with a recovery code on an account whose only second factor is its codes", () => {
	it("still writes the new password and signs in at once", async () => {
		const owner = await account(false);

		const reset = await resetWith(owner.email, owner.codes[0]);
		const body = (await reset.json()) as { status: string };

		expect(reset.status).toBe(200);
		expect(body.status).toBe("password_reset");
		expect(cookieIn(reset, DEFAULT_COOKIE_NAMES.session)).not.toBeNull();
	});

	it("gives a session that cannot replace the codes, so the owner's other codes still work (E-3960)", async () => {
		const owner = await account(false);
		const reset = await resetWith(owner.email, owner.codes[0]);
		const { session } = (await reset.json()) as { session: { factors: string[] } };

		const regenerated = await mounted.handler(
			postTo(
				"/factor/recovery/generate",
				{},
				withSession(cookieIn(reset, DEFAULT_COOKIE_NAMES.session) ?? ""),
			),
		);
		const takenBack = await resetWith(owner.email, owner.codes[1]);

		expect(session.factors).toStrictEqual(["password"]);
		expect([regenerated.status, await errorCodeOf(regenerated)]).toStrictEqual([
			403,
			"freshness_required",
		]);
		expect(takenBack.status).toBe(200);
	});

	it("gives a session that cannot enrol TOTP on the account (E-3960)", async () => {
		const owner = await account(false);
		const reset = await resetWith(owner.email, owner.codes[0]);

		const started = await mounted.handler(
			postTo(
				"/factor/totp/enroll/start",
				{},
				withSession(cookieIn(reset, DEFAULT_COOKIE_NAMES.session) ?? ""),
			),
		);

		expect([started.status, await errorCodeOf(started)]).toStrictEqual([403, "freshness_required"]);
	});
});
