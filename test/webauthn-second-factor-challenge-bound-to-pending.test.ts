import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { confirmAddressOf, type MountedAuth, mountAuth, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";
import { createVirtualAuthenticator, type VirtualAuthenticator } from "./webauthn-simulator.js";

//a second-factor challenge belongs to the pending sign-in that started it, not to the whole account
const PASSWORD = "correct-horse-battery-staple";
const RELYING_PARTY_ID = "app.example.com";
let mounted: MountedAuth;
let accounts = 0;

beforeAll(async () => {
	mounted = await mountAuth("webauthn_challenge_pending", {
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
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

function cookieIn(answer: Response, name: string): string {
	for (const header of answer.headers.getSetCookie()) {
		const pair = header.split(";")[0] ?? "";
		const separator = pair.indexOf("=");
		if (pair.slice(0, separator) === name) {
			return pair.slice(separator + 1);
		}
	}
	throw new Error(`the answer set no ${name} cookie`);
}

interface Registered {
	readonly email: string;
	readonly authenticator: VirtualAuthenticator;
}

async function accountWithAPasskey(): Promise<Registered> {
	accounts += 1;
	const email = `bound${accounts}@example.com`;
	const signedUp = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	await confirmAddressOf(mounted, email);
	const withSession = {
		Cookie: `${DEFAULT_COOKIE_NAMES.session}=${cookieIn(signedUp, DEFAULT_COOKIE_NAMES.session)}`,
	};
	const authenticator = await createVirtualAuthenticator({
		relyingPartyId: RELYING_PARTY_ID,
		origin: TEST_ORIGIN,
		flags: { userVerified: true, backupEligible: true, backupState: true },
	});
	const started = await mounted.handler(postTo("/factor/webauthn/register/start", {}, withSession));
	const { challengeToken } = (await started.json()) as { challengeToken: string };
	const finished = await mounted.handler(
		postTo(
			"/factor/webauthn/register/finish",
			{
				challengeToken,
				response: await authenticator.attest({ challenge: challengeToken }),
				label: "A key",
			},
			withSession,
		),
	);
	expect([started.status, finished.status]).toStrictEqual([200, 200]);
	return { email, authenticator };
}

async function pendingSignIn(registered: Registered): Promise<Record<string, string>> {
	const signedIn = await mounted.handler(
		postTo("/sign-in/password", { email: registered.email, password: PASSWORD }),
	);
	expect(((await signedIn.json()) as { status: string }).status).toBe("second_factor_required");
	return {
		Cookie: `${DEFAULT_COOKIE_NAMES.pending}=${cookieIn(signedIn, DEFAULT_COOKIE_NAMES.pending)}`,
	};
}

async function challengeStartedUnder(pending: Record<string, string>): Promise<string> {
	const started = await mounted.handler(postTo("/factor/webauthn/authenticate/start", {}, pending));
	expect(started.status).toBe(200);
	return ((await started.json()) as { challengeToken: string }).challengeToken;
}

async function finishUnder(
	pending: Record<string, string>,
	registered: Registered,
	challengeToken: string,
): Promise<string> {
	const finished = await mounted.handler(
		postTo(
			"/factor/webauthn/authenticate/finish",
			{
				challengeToken,
				response: await registered.authenticator.assert({ challenge: challengeToken }),
			},
			pending,
		),
	);
	const body = (await finished.json()) as { status?: string; error?: { code: string } };
	return `${finished.status} ${body.error?.code ?? body.status}`;
}

describe("a second-factor passkey challenge", () => {
	it("is refused when finished under another pending sign-in of the same account", async () => {
		const registered = await accountWithAPasskey();
		const first = await pendingSignIn(registered);
		const second = await pendingSignIn(registered);
		const challengeToken = await challengeStartedUnder(first);

		expect(await finishUnder(second, registered, challengeToken)).toBe(
			"400 webauthn_challenge_invalid",
		);
	});

	it("stays usable by the pending sign-in that started it after another one presented it", async () => {
		const registered = await accountWithAPasskey();
		const first = await pendingSignIn(registered);
		const second = await pendingSignIn(registered);
		const challengeToken = await challengeStartedUnder(first);
		await finishUnder(second, registered, challengeToken);

		expect(await finishUnder(first, registered, challengeToken)).toBe("200 signed_in");
	});

	it("is spent once by the pending sign-in that started it", async () => {
		const registered = await accountWithAPasskey();
		const first = await pendingSignIn(registered);
		const challengeToken = await challengeStartedUnder(first);

		expect(await finishUnder(first, registered, challengeToken)).toBe("200 signed_in");
	});
});
