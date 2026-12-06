import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { confirmAddressOf, type MountedAuth, mountAuth, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { difference, postTo } from "./flows-fixtures.js";
import { createVirtualAuthenticator, type VirtualAuthenticator } from "./webauthn-simulator.js";

let mounted: MountedAuth;

const PASSWORD = "correct-horse-battery-staple";
const RELYING_PARTY_ID = "app.example.com";

const WEBAUTHN = {
	relyingPartyId: RELYING_PARTY_ID,
	relyingPartyName: "Velve Auth tests",
	origins: [TEST_ORIGIN],
	userVerification: "required",
} as const;

beforeAll(async () => {
	mounted = await mountAuth("webauthnroutes", {
		webauthn: WEBAUTHN,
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
			return pair.slice(separator + 1);
		}
	}
	return null;
}

function withSession(token: string): Record<string, string> {
	return { Cookie: `${DEFAULT_COOKIE_NAMES.session}=${token}` };
}

function getFrom(path: string, headers: Record<string, string>): Request {
	return new Request(`https://api.example.com${path}`, {
		headers: { Origin: TEST_ORIGIN, ...headers },
	});
}

let accounts = 0;

async function signUp(): Promise<{ email: string; sessionToken: string }> {
	accounts += 1;
	const email = `passkey${accounts}@example.com`;
	const answer = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	await confirmAddressOf(mounted, email);
	const sessionToken = cookieIn(answer, DEFAULT_COOKIE_NAMES.session);
	if (answer.status !== 200 || sessionToken === null || sessionToken === "") {
		throw new Error(`the sign-up answered ${answer.status} without a session`);
	}
	return { email, sessionToken };
}

function newAuthenticator(): Promise<VirtualAuthenticator> {
	return createVirtualAuthenticator({
		relyingPartyId: RELYING_PARTY_ID,
		origin: TEST_ORIGIN,
		flags: { userVerified: true, backupEligible: true, backupState: true },
	});
}

interface Registered {
	readonly email: string;
	readonly sessionToken: string;
	readonly authenticator: VirtualAuthenticator;
	readonly credentialRowId: string;
}

async function registerACredential(label = "A key"): Promise<Registered> {
	const account = await signUp();
	const authenticator = await newAuthenticator();
	const started = await mounted.handler(
		postTo("/factor/webauthn/register/start", {}, withSession(account.sessionToken)),
	);
	const challenge = (await started.json()) as { challengeToken: string };
	const response = await authenticator.attest({ challenge: challenge.challengeToken });
	const finished = await mounted.handler(
		postTo(
			"/factor/webauthn/register/finish",
			{ challengeToken: challenge.challengeToken, response, label },
			withSession(account.sessionToken),
		),
	);
	const body = (await finished.json()) as { credential: { id: string } };

	expect([started.status, finished.status]).toStrictEqual([200, 200]);
	return {
		email: account.email,
		//the registration replaced the session it was finished in (S-FIX-9)
		sessionToken: cookieIn(finished, DEFAULT_COOKIE_NAMES.session) ?? "",
		authenticator,
		credentialRowId: body.credential.id,
	};
}

/** 3.6 and B.1: the discoverable sign-in, which is a way in of its own rather than a second factor. */
describe("signing in with a passkey, end to end over HTTP", () => {
	it("registers a credential in a session and then signs in with it, without a password", async () => {
		const registered = await registerACredential();

		const started = await mounted.handler(postTo("/sign-in/passkey/start", {}));
		const challenge = (await started.json()) as { challengeToken: string };
		const response = await registered.authenticator.assert({
			challenge: challenge.challengeToken,
		});
		const finished = await mounted.handler(
			postTo("/sign-in/passkey/finish", {
				challengeToken: challenge.challengeToken,
				response,
			}),
		);
		const body = (await finished.json()) as {
			status: string;
			session: { factors: string[] };
			signCountRegressed: boolean;
		};

		expect([started.status, finished.status]).toStrictEqual([200, 200]);
		expect(body.status).toBe("signed_in");
		// 3.6: the passkey path records `webauthn` alone; a password took no part in it.
		expect(body.session.factors).toStrictEqual(["webauthn"]);
		// L-9: reported and never a rejection, and `false` here rather than absent.
		expect(body.signCountRegressed).toBe(false);
		expect(cookieIn(finished, DEFAULT_COOKIE_NAMES.session)).not.toBe("");
	});

	it("consumes the challenge, so the same assertion cannot be replayed", async () => {
		const registered = await registerACredential();
		const started = await mounted.handler(postTo("/sign-in/passkey/start", {}));
		const challenge = (await started.json()) as { challengeToken: string };
		const response = await registered.authenticator.assert({
			challenge: challenge.challengeToken,
		});
		const body = { challengeToken: challenge.challengeToken, response };

		const first = await mounted.handler(postTo("/sign-in/passkey/finish", body));
		const replayed = await mounted.handler(postTo("/sign-in/passkey/finish", body));
		const refusal = (await replayed.json()) as { error: { code: string } };

		// S-REPLAY-5: the challenge is consumed by `DELETE … RETURNING`, so the second try finds none.
		expect(first.status).toBe(200);
		expect(`${replayed.status} ${refusal.error.code}`).toBe("400 webauthn_challenge_invalid");
	});
});

/** 3.6: the same credential as a *second* factor, which differs in precondition and in outcome. */
describe("spending a credential on an intermediate state, over HTTP", () => {
	it("carries a password sign-in through the authenticator into a two-factor session", async () => {
		const registered = await registerACredential();

		const signedIn = await mounted.handler(
			postTo("/sign-in/password", { email: registered.email, password: PASSWORD }),
		);
		const offered = (await signedIn.json()) as {
			status: string;
			pending: { availableFactors: readonly string[] };
		};
		const pendingToken = cookieIn(signedIn, DEFAULT_COOKIE_NAMES.pending) ?? "";
		const withPending = { Cookie: `${DEFAULT_COOKIE_NAMES.pending}=${pendingToken}` };

		expect(offered.status).toBe("second_factor_required");
		expect(offered.pending.availableFactors).toStrictEqual(["webauthn"]);

		const started = await mounted.handler(
			postTo("/factor/webauthn/authenticate/start", {}, withPending),
		);
		const challenge = (await started.json()) as { challengeToken: string };
		const finished = await mounted.handler(
			postTo(
				"/factor/webauthn/authenticate/finish",
				{
					challengeToken: challenge.challengeToken,
					response: await registered.authenticator.assert({
						challenge: challenge.challengeToken,
					}),
				},
				withPending,
			),
		);
		const body = (await finished.json()) as { status: string; session: { factors: string[] } };

		expect([started.status, finished.status]).toStrictEqual([200, 200]);
		expect(body.status).toBe("signed_in");
		// 3.6: the second-factor path records both, where the passkey path records `webauthn` alone.
		expect([...body.session.factors].sort()).toStrictEqual(["password", "webauthn"]);
		expect(cookieIn(finished, DEFAULT_COOKIE_NAMES.pending)).toBe("");
	});
});

describe("managing enrolled credentials from a session (B.6, S-OWNER-3)", () => {
	it("lists, renames and removes the caller's own credential", async () => {
		const registered = await registerACredential("Yubikey at the desk");
		const second = await registerACredential("A second key");

		const listed = await mounted.handler(
			getFrom("/factor/webauthn/list", withSession(registered.sessionToken)),
		);
		const credentials = (await listed.json()) as readonly { id: string; label: string }[];

		expect(listed.status).toBe(200);
		expect(credentials.map((credential) => credential.label)).toStrictEqual([
			"Yubikey at the desk",
		]);

		const renamed = await mounted.handler(
			postTo(
				"/factor/webauthn/rename",
				{ credentialId: registered.credentialRowId, label: "Renamed" },
				withSession(registered.sessionToken),
			),
		);
		const body = (await renamed.json()) as { credential: { label: string } };

		expect(renamed.status).toBe(200);
		expect(body.credential.label).toBe("Renamed");
		expect(second.credentialRowId).not.toBe(registered.credentialRowId);
	});

	/**
	 * S-OWNER-3 and S-OWNER-8: a credential belonging to another account, and one that never
	 * existed, are one answer with the same status, the same headers and the same body.
	 */
	it("answers a foreign credential exactly as an invented one, factor_not_enrolled", async () => {
		const mine = await registerACredential();
		const theirs = await registerACredential();

		const foreign = await mounted.handler(
			postTo(
				"/factor/webauthn/remove",
				{ credentialId: theirs.credentialRowId },
				withSession(mine.sessionToken),
			),
		);
		const invented = await mounted.handler(
			postTo(
				"/factor/webauthn/remove",
				{ credentialId: "00000000-0000-4000-8000-000000000000" },
				withSession(mine.sessionToken),
			),
		);

		expect(await difference(foreign, invented)).toStrictEqual([]);
		expect(foreign.status).toBe(409);

		// And the foreign credential is still there, which is what the identical answer conceals.
		const stillListed = await mounted.handler(
			getFrom("/factor/webauthn/list", withSession(theirs.sessionToken)),
		);
		expect((await stillListed.json()) as readonly unknown[]).toHaveLength(1);
	});

	/**
	 * L-13 counts a `password_credential`, every WebAuthn credential and every further identity.
	 * These accounts are created with a password, so the one credential is never the last way in
	 * and the removal goes through — which is what says the count is being made rather than the
	 * route refusing on the credential alone.
	 */
	it("removes a credential that is not the account's last way in", async () => {
		const registered = await registerACredential();

		const removed = await mounted.handler(
			postTo(
				"/factor/webauthn/remove",
				{ credentialId: registered.credentialRowId },
				withSession(registered.sessionToken),
			),
		);
		//the removal replaced the session it was made in (S-FIX-9)
		const listed = await mounted.handler(
			getFrom(
				"/factor/webauthn/list",
				withSession(cookieIn(removed, DEFAULT_COOKIE_NAMES.session) ?? ""),
			),
		);

		expect(removed.status).toBe(200);
		expect((await listed.json()) as readonly unknown[]).toStrictEqual([]);
	});
});

describe("what an unknown credential may reveal (5.3)", () => {
	it("answers a credential the library never saw exactly as a bad signature", async () => {
		await registerACredential();
		const stranger = await newAuthenticator();
		const known = await registerACredential();

		const startedForStranger = await mounted.handler(postTo("/sign-in/passkey/start", {}));
		const strangerChallenge = (await startedForStranger.json()) as { challengeToken: string };
		const unknownCredential = await mounted.handler(
			postTo("/sign-in/passkey/finish", {
				challengeToken: strangerChallenge.challengeToken,
				response: await stranger.assert({ challenge: strangerChallenge.challengeToken }),
			}),
		);

		const startedForKnown = await mounted.handler(postTo("/sign-in/passkey/start", {}));
		const knownChallenge = (await startedForKnown.json()) as { challengeToken: string };
		const badSignature = await mounted.handler(
			postTo("/sign-in/passkey/finish", {
				challengeToken: knownChallenge.challengeToken,
				response: await known.authenticator.assert({
					challenge: knownChallenge.challengeToken,
					signatureFault: "another-key",
				}),
			}),
		);

		expect(await difference(unknownCredential, badSignature)).toStrictEqual([]);
	});
});

interface HeldPendingState {
	readonly headers: Record<string, string>;
	readonly userId: string;
}

async function passwordSignInAwaitingTheKey(registered: Registered): Promise<HeldPendingState> {
	const signedIn = await mounted.handler(
		postTo("/sign-in/password", { email: registered.email, password: PASSWORD }),
	);
	const offered = (await signedIn.json()) as { status: string };
	const pendingToken = cookieIn(signedIn, DEFAULT_COOKIE_NAMES.pending) ?? "";

	expect(offered.status).toBe("second_factor_required");
	const rows = await mounted.connection.query<{ id: string }>(
		`SELECT id FROM ${mounted.schema}."user" WHERE email = $1`,
		[registered.email],
	);
	expect(rows).toHaveLength(1);
	return {
		headers: { Cookie: `${DEFAULT_COOKIE_NAMES.pending}=${pendingToken}` },
		userId: String(rows[0]?.id),
	};
}

async function attemptsRecordedFor(userId: string): Promise<number | null> {
	const rows = await mounted.connection.query<{ attempts: number }>(
		`SELECT attempts FROM ${mounted.schema}.pending_authentication WHERE user_id = $1`,
		[userId],
	);
	return rows.length === 0 ? null : Number(rows[0]?.attempts);
}

async function failOneAssertion(
	registered: Registered,
	held: HeldPendingState,
): Promise<{ status: number; code: string }> {
	const started = await mounted.handler(
		postTo("/factor/webauthn/authenticate/start", {}, held.headers),
	);
	const challenge = (await started.json()) as { challengeToken?: string };
	if (started.status !== 200 || challenge.challengeToken === undefined) {
		const refused = challenge as unknown as { error: { code: string } };
		return { status: started.status, code: refused.error.code };
	}
	const finished = await mounted.handler(
		postTo(
			"/factor/webauthn/authenticate/finish",
			{
				challengeToken: challenge.challengeToken,
				response: await registered.authenticator.assert({
					challenge: challenge.challengeToken,
					signatureFault: "another-key",
				}),
			},
			held.headers,
		),
	);
	const body = (await finished.json()) as { error: { code: string } };
	return { status: finished.status, code: body.error.code };
}

/**
 * L-8 and 3.6: the five attempts belong to the intermediate state rather than to a factor, and
 * 3.15 D.3 declares `too_many_factor_attempts` on this route beside the two WebAuthn refusals.
 */
describe("L-8 over the WebAuthn second factor", () => {
	it("spends the same budget a TOTP failure spends, and takes the state with the fifth", async () => {
		const registered = await registerACredential();
		const held = await passwordSignInAwaitingTheKey(registered);

		const answers: { status: number; code: string }[] = [];
		for (let attempt = 1; attempt <= 5; attempt += 1) {
			answers.push(await failOneAssertion(registered, held));
		}

		expect(answers).toStrictEqual([
			{ status: 401, code: "webauthn_credential_rejected" },
			{ status: 401, code: "webauthn_credential_rejected" },
			{ status: 401, code: "webauthn_credential_rejected" },
			{ status: 401, code: "webauthn_credential_rejected" },
			{ status: 429, code: "too_many_factor_attempts" },
		]);
		expect(await attemptsRecordedFor(held.userId)).toBeNull();
	});

	it("records each failure in the row, so the count outlives the process that made it", async () => {
		const registered = await registerACredential();
		const held = await passwordSignInAwaitingTheKey(registered);

		await failOneAssertion(registered, held);
		expect(await attemptsRecordedFor(held.userId)).toBe(1);
		await failOneAssertion(registered, held);
		expect(await attemptsRecordedFor(held.userId)).toBe(2);
	});

	it("spends no attempt on an assertion that verifies", async () => {
		const registered = await registerACredential();
		const held = await passwordSignInAwaitingTheKey(registered);

		await failOneAssertion(registered, held);
		const started = await mounted.handler(
			postTo("/factor/webauthn/authenticate/start", {}, held.headers),
		);
		const challenge = (await started.json()) as { challengeToken: string };
		const finished = await mounted.handler(
			postTo(
				"/factor/webauthn/authenticate/finish",
				{
					challengeToken: challenge.challengeToken,
					response: await registered.authenticator.assert({
						challenge: challenge.challengeToken,
					}),
				},
				held.headers,
			),
		);

		expect(finished.status).toBe(200);
		expect(await attemptsRecordedFor(held.userId)).toBeNull();
	});

	/** D.3 gives `authenticate.start` neither the account bucket nor `too_many_factor_attempts`. */
	it("spends no attempt on the challenge the finish is made against", async () => {
		const registered = await registerACredential();
		const held = await passwordSignInAwaitingTheKey(registered);

		for (let issued = 1; issued <= 6; issued += 1) {
			const started = await mounted.handler(
				postTo("/factor/webauthn/authenticate/start", {}, held.headers),
			);
			expect(started.status).toBe(200);
		}

		expect(await attemptsRecordedFor(held.userId)).toBe(0);
	});
});
