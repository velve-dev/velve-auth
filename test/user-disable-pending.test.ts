import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeStepAt, totpCodeForStep } from "../src/core/factor/totp/index.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { createTestClock, type TestClock } from "../src/testing/index.js";
import { confirmAddressOf, type MountedAuth, mountAuth } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";
import { secretBytesOfBase32 } from "./totp-fixtures.js";

//a pending sign-in begun before user.disable must not complete after user.enable, as a link presented meanwhile does not (E-2880)

let mounted: MountedAuth;
let clock: TestClock;
const PASSWORD = "correct-horse-battery-staple";
const STEP = 30_000;

beforeAll(async () => {
	clock = createTestClock();
	mounted = await mountAuth("disable_pending", {
		clock,
		rateLimit: {
			perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
			perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
		},
	});
});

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

let accounts = 0;

async function pendingOnAnAccountWithTotp(): Promise<{
	userId: string;
	pending: string;
	secret: string;
}> {
	accounts += 1;
	const email = `disable${accounts}@example.com`;
	const signedUp = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	const userId = ((await signedUp.clone().json()) as { user: { id: string } }).user.id;
	await confirmAddressOf(mounted, email);
	const first = cookieIn(signedUp, DEFAULT_COOKIE_NAMES.session);
	if (first === null) throw new Error("no session from sign-up");
	const started = await mounted.handler(
		postTo("/factor/totp/enroll/start", {}, withSession(first)),
	);
	const { secretBase32 } = (await started.json()) as { secretBase32: string };
	await mounted.handler(
		postTo("/factor/totp/enroll/finish", { code: codeNow(secretBase32) }, withSession(first)),
	);
	clock.advanceBy(2 * STEP);
	const answer = await mounted.handler(postTo("/sign-in/password", { email, password: PASSWORD }));
	const pending = cookieIn(answer, DEFAULT_COOKIE_NAMES.pending);
	if (pending === null) throw new Error("no pending cookie");
	return { userId, pending, secret: secretBase32 };
}

describe("a pending sign-in across user.disable and user.enable", () => {
	it("is refused while the account is disabled and stays refused after it is enabled", async () => {
		const state = await pendingOnAnAccountWithTotp();
		await mounted.auth.user.disable({ userId: state.userId, reason: "suspected takeover" });

		const whileDisabled = await mounted.handler(
			postTo("/factor/totp/verify", { code: codeNow(state.secret) }, withPending(state.pending)),
		);
		expect(whileDisabled.status).toBe(401);

		await mounted.auth.user.enable({ userId: state.userId });
		clock.advanceBy(STEP);
		const afterEnable = await mounted.handler(
			postTo("/factor/totp/verify", { code: codeNow(state.secret) }, withPending(state.pending)),
		);
		expect(afterEnable.status).toBe(401);
		expect(cookieIn(afterEnable, DEFAULT_COOKIE_NAMES.session)).toBeNull();
	});

	it("does not complete after a disable and enable it was never presented across", async () => {
		const state = await pendingOnAnAccountWithTotp();
		await mounted.auth.user.disable({ userId: state.userId, reason: "suspected takeover" });
		await mounted.auth.user.enable({ userId: state.userId });

		const afterEnable = await mounted.handler(
			postTo("/factor/totp/verify", { code: codeNow(state.secret) }, withPending(state.pending)),
		);
		expect(afterEnable.status).toBe(401);
	});
});
