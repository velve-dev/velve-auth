import { afterEach, describe, expect, it } from "vitest";
import type { EmailMessage } from "../src/core/auth/config.js";
import { timeStepAt, totpCodeForStep } from "../src/core/factor/totp/index.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { type MountedAuth, mountAuth, requestTo, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import {
	codeCarrying,
	createStubProvider,
	oauthConfigFor,
	type StubProvider,
} from "./oauth-provider.js";
import { insertPasskey, insertRecoveryCode } from "./security-state-fixtures.js";
import { secretBytesOfBase32 } from "./totp-fixtures.js";

/**
 * An account at an address nobody has proven yet is one anybody could have created. Until its
 * owner confirms the address it gets no way in beyond what it was created with, and the first
 * confirmation removes every way in the owner did not prove and every session from before.
 */

const OWNER = "owner@example.com";
const PASSWORD = "the password somebody chose";
const SUBJECT = "a-provider-account";
const RELYING_PARTY_ID = "app.example.com";
const SESSION = DEFAULT_COOKIE_NAMES.session;

const mounted: MountedAuth[] = [];

afterEach(async () => {
	for (const instance of mounted.splice(0)) {
		await dropSchema(instance.connection, instance.schema);
		await instance.connection.close();
	}
});

async function mountWith(
	prefix: string,
	provider: { readonly trusted: boolean; readonly claims: Record<string, unknown> },
): Promise<{ mount: MountedAuth; stub: StubProvider }> {
	const stub = await createStubProvider({
		claims: { sub: SUBJECT, ...provider.claims },
	});
	const mount = await mountAuth(prefix, {
		oauth: oauthConfigFor({ openIdConnect: false, trusted: provider.trusted }),
		fetch: stub.fetch,
		webauthn: {
			relyingPartyId: RELYING_PARTY_ID,
			relyingPartyName: "Velve Auth tests",
			origins: [TEST_ORIGIN],
			userVerification: "required",
		},
	});
	mounted.push(mount);
	return { mount, stub };
}

function sessionCookieOf(answer: Response): string | null {
	for (const header of answer.headers.getSetCookie()) {
		const [pair = ""] = header.split(";");
		const separator = pair.indexOf("=");
		if (pair.slice(0, separator) === SESSION) {
			const value = pair.slice(separator + 1);
			return value === "" ? null : `${SESSION}=${value}`;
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

async function readsAnAccount(mount: MountedAuth, cookie: string): Promise<boolean> {
	const answer = await mount.handler(requestTo("/session", { method: "GET", cookie }));
	const body = (await answer.json()) as { session?: unknown } | null;
	return body !== null && body.session !== undefined;
}

function lastTokenOf(mount: MountedAuth, kind: EmailMessage["kind"]): string {
	const message = mount.email.messages.filter((each) => each.kind === kind).at(-1);
	if (message === undefined || !("token" in message)) {
		throw new Error(`no ${kind} message with a token was sent`);
	}
	return message.token;
}

async function userIdOf(mount: MountedAuth): Promise<string> {
	const [row] = await mount.connection.query<{ id: string }>(
		`SELECT id FROM ${mount.schema}.user WHERE email = $1`,
		[OWNER],
	);
	if (row === undefined) {
		throw new Error(`no account for ${OWNER}`);
	}
	return row.id;
}

async function countOf(mount: MountedAuth, table: string, userId: string): Promise<number> {
	const [row] = await mount.connection.query<{ total: number }>(
		`SELECT count(*)::int AS total FROM ${mount.schema}.${table} WHERE user_id = $1`,
		[userId],
	);
	return row?.total ?? 0;
}

async function ownerRedeemsAMagicLink(mount: MountedAuth): Promise<Response> {
	await post(mount, "/sign-in/magic-link/request", { email: OWNER });
	return post(mount, "/sign-in/magic-link/redeem", { token: lastTokenOf(mount, "magic_link") });
}

async function signInThroughTheProvider(mount: MountedAuth): Promise<Response> {
	const started = await post(mount, "/sign-in/oauth/start", { provider: "stubby" });
	const body = (await started.json()) as {
		authorizationUrl: string;
		stateCookie: { value: string };
	};
	const url = new URL(body.authorizationUrl);
	const state = url.searchParams.get("state") ?? "";
	const code = codeCarrying(url.searchParams.get("nonce"));
	return mount.handler(
		requestTo(`/sign-in/oauth/callback/stubby?code=${code}&state=${encodeURIComponent(state)}`, {
			method: "GET",
			cookie: `__Host-velve_oauth_state=${body.stateCookie.value}`,
		}),
	);
}

async function codeOf(answer: Response): Promise<string | undefined> {
	const body = (await answer.json()) as { error?: { code?: string } };
	return body.error?.code;
}

//a malformed response is refused as invalid_input before the challenge is read
const A_WELL_FORMED_REGISTRATION = {
	id: "AAAA",
	rawId: "AAAA",
	type: "public-key",
	clientExtensionResults: {},
	response: { clientDataJSON: "AAAA", attestationObject: "AAAA" },
};

async function everyAdditionAnswers(mount: MountedAuth, cookie: string): Promise<unknown[]> {
	const additions = [
		await post(mount, "/factor/totp/enroll/start", {}, cookie),
		await post(mount, "/factor/totp/enroll/finish", { code: "000000" }, cookie),
		await post(mount, "/factor/recovery/generate", {}, cookie),
		await post(mount, "/factor/webauthn/register/start", {}, cookie),
		await post(
			mount,
			"/factor/webauthn/register/finish",
			{ challengeToken: "none", response: A_WELL_FORMED_REGISTRATION, label: "a key" },
			cookie,
		),
		await post(mount, "/identity/link/start", { provider: "stubby" }, cookie),
	];
	return Promise.all(additions.map(async (answer) => [answer.status, await codeOf(answer)]));
}

const UNCONFIRMED = [409, "address_not_confirmed"];

//the passkey finish spends its challenge first, and no start an unconfirmed account made issued one
const REFUSED_AS_UNCONFIRMED = [
	UNCONFIRMED,
	UNCONFIRMED,
	UNCONFIRMED,
	UNCONFIRMED,
	[400, "webauthn_challenge_invalid"],
	UNCONFIRMED,
];

describe("an account whose address nobody has confirmed", () => {
	it("refuses a TOTP secret, recovery codes, a passkey and a linked identity", async () => {
		const { mount } = await mountWith("unconfirmedrefuses", {
			trusted: false,
			claims: { email: "elsewhere@example.com", email_verified: true },
		});
		const signedUp = await post(mount, "/sign-up", { email: OWNER, password: PASSWORD });

		expect(await everyAdditionAnswers(mount, requireSessionCookie(signedUp))).toStrictEqual(
			REFUSED_AS_UNCONFIRMED,
		);
		const userId = await userIdOf(mount);
		for (const table of ["totp_credential", "recovery_code", "webauthn_credential", "identity"]) {
			expect(await countOf(mount, table, userId)).toBe(0);
		}
	});

	it("refuses them on an account an untrusted provider created", async () => {
		const { mount } = await mountWith("unconfirmeduntrusted", {
			trusted: false,
			claims: { email: OWNER, email_verified: true },
		});
		const created = await signInThroughTheProvider(mount);

		expect(await everyAdditionAnswers(mount, requireSessionCookie(created))).toStrictEqual(
			REFUSED_AS_UNCONFIRMED,
		);
	});

	it("allows them once a trusted provider that verified the address created the account", async () => {
		const { mount } = await mountWith("unconfirmedtrusted", {
			trusted: true,
			claims: { email: OWNER, email_verified: true },
		});
		const cookie = requireSessionCookie(await signInThroughTheProvider(mount));

		const totp = await post(mount, "/factor/totp/enroll/start", {}, cookie);
		const passkey = await post(mount, "/factor/webauthn/register/start", {}, cookie);
		const codes = await post(mount, "/factor/recovery/generate", {}, cookie);

		expect([totp.status, passkey.status, codes.status]).toStrictEqual([200, 200, 200]);
	});
});

describe("the first confirmation of an address", () => {
	it("removes an identity an untrusted provider attached and its way back in", async () => {
		const { mount } = await mountWith("firstconfirmidentity", {
			trusted: false,
			claims: { email: OWNER, email_verified: false },
		});
		const created = await signInThroughTheProvider(mount);
		const creatorsCookie = requireSessionCookie(created);
		const userId = await userIdOf(mount);

		const owner = await ownerRedeemsAMagicLink(mount);
		expect(((await owner.json()) as { status: string }).status).toBe("signed_in");
		const returning = await signInThroughTheProvider(mount);

		expect(await countOf(mount, "identity", userId)).toBe(0);
		expect(sessionCookieOf(returning)).toBeNull();
		expect(await readsAnAccount(mount, creatorsCookie)).toBe(false);
	});

	it("keeps an identity a trusted provider verified this very address for", async () => {
		const { mount } = await mountWith("firstconfirmtrusted", {
			trusted: true,
			claims: { email: OWNER, email_verified: true },
		});
		await signInThroughTheProvider(mount);
		const userId = await userIdOf(mount);
		await mount.connection.query(
			`UPDATE ${mount.schema}.user SET email_verified_at = NULL WHERE id = $1`,
			[userId],
		);
		await mount.reseal(userId);

		await ownerRedeemsAMagicLink(mount);

		expect(await countOf(mount, "identity", userId)).toBe(1);
		expect(sessionCookieOf(await signInThroughTheProvider(mount))).not.toBeNull();
	});

	it("removes every passkey, TOTP secret and recovery code that was there before", async () => {
		const { mount } = await mountWith("firstconfirmfactors", {
			trusted: false,
			claims: { email: "elsewhere@example.com" },
		});
		await post(mount, "/sign-up", { email: OWNER, password: PASSWORD });
		const userId = await userIdOf(mount);
		await insertPasskey(mount.connection, mount.schema, userId);
		await insertRecoveryCode(mount.connection, mount.schema, userId);
		await mount.connection.query(
			`INSERT INTO ${mount.schema}.totp_credential (user_id, secret_enc, key_version, confirmed_at)
			 VALUES ($1, $2, 1, now())`,
			[userId, Buffer.alloc(48, 1)],
		);
		await mount.reseal(userId);

		const owner = await ownerRedeemsAMagicLink(mount);

		expect(((await owner.json()) as { status: string }).status).toBe("signed_in");
		for (const table of [
			"password_credential",
			"webauthn_credential",
			"totp_credential",
			"recovery_code",
		]) {
			expect(await countOf(mount, table, userId)).toBe(0);
		}
	});

	it("ends the session of whoever created a passwordless account at the address", async () => {
		const { mount } = await mountWith("firstconfirmpasswordless", {
			trusted: false,
			claims: { email: "elsewhere@example.com" },
		});
		const creatorsCookie = requireSessionCookie(
			await post(mount, "/sign-up/passwordless", { email: OWNER }),
		);
		expect(await readsAnAccount(mount, creatorsCookie)).toBe(true);

		const owner = await ownerRedeemsAMagicLink(mount);

		expect(await readsAnAccount(mount, requireSessionCookie(owner))).toBe(true);
		expect(await readsAnAccount(mount, creatorsCookie)).toBe(false);
	});

	it("replaces the session the confirmation link is redeemed in and keeps the password it set", async () => {
		const { mount } = await mountWith("firstconfirmlink", {
			trusted: false,
			claims: { email: "elsewhere@example.com" },
		});
		const signUpCookie = requireSessionCookie(
			await post(mount, "/sign-up", { email: OWNER, password: PASSWORD }),
		);
		const userId = await userIdOf(mount);

		const confirmed = await post(
			mount,
			"/email/redeem-verification",
			{ token: lastTokenOf(mount, "email_verification") },
			signUpCookie,
		);

		expect(confirmed.status).toBe(200);
		expect(await readsAnAccount(mount, signUpCookie)).toBe(false);
		expect(await readsAnAccount(mount, requireSessionCookie(confirmed))).toBe(true);
		expect(await countOf(mount, "password_credential", userId)).toBe(1);
		expect(await countOf(mount, "session", userId)).toBe(1);
	});
});

async function ownerResetsThePassword(mount: MountedAuth, password: string): Promise<Response> {
	await post(mount, "/password/request-reset", { email: OWNER });
	return post(mount, "/password/redeem-reset", {
		token: lastTokenOf(mount, "password_reset"),
		newPassword: password,
	});
}

async function emailVerified(mount: MountedAuth): Promise<boolean> {
	const [row] = await mount.connection.query<{ verified: boolean }>(
		`SELECT email_verified_at IS NOT NULL AS verified FROM ${mount.schema}.user WHERE email = $1`,
		[OWNER],
	);
	return row?.verified ?? false;
}

describe("a mailed password reset on an account whose address nobody has confirmed", () => {
	it("confirms the address and removes an identity an untrusted provider attached", async () => {
		const { mount } = await mountWith("resetidentity", {
			trusted: false,
			claims: { email: OWNER, email_verified: false },
		});
		const creatorsCookie = requireSessionCookie(await signInThroughTheProvider(mount));
		const userId = await userIdOf(mount);

		const reset = await ownerResetsThePassword(mount, "the owner's own new password");
		const returning = await signInThroughTheProvider(mount);
		const owner = await post(mount, "/sign-in/password", {
			email: OWNER,
			password: "the owner's own new password",
		});

		expect(((await reset.json()) as { status: string }).status).toBe("password_reset");
		expect(await emailVerified(mount)).toBe(true);
		expect(await countOf(mount, "identity", userId)).toBe(0);
		expect(sessionCookieOf(returning)).toBeNull();
		expect(await readsAnAccount(mount, creatorsCookie)).toBe(false);
		expect(await readsAnAccount(mount, requireSessionCookie(owner))).toBe(true);
	});

	it("asks for no second factor set before and removes every factor with it", async () => {
		const { mount } = await mountWith("resetfactors", {
			trusted: false,
			claims: { email: "elsewhere@example.com" },
		});
		await post(mount, "/sign-up", { email: OWNER, password: PASSWORD });
		const userId = await userIdOf(mount);
		await insertPasskey(mount.connection, mount.schema, userId);
		await insertRecoveryCode(mount.connection, mount.schema, userId);
		await mount.connection.query(
			`INSERT INTO ${mount.schema}.totp_credential (user_id, secret_enc, key_version, confirmed_at)
			 VALUES ($1, $2, 1, now())`,
			[userId, Buffer.alloc(48, 1)],
		);
		await mount.reseal(userId);

		const reset = await ownerResetsThePassword(mount, "the owner's own new password");

		expect(((await reset.json()) as { status: string }).status).toBe("password_reset");
		expect(await emailVerified(mount)).toBe(true);
		for (const table of ["webauthn_credential", "totp_credential", "recovery_code"]) {
			expect(await countOf(mount, table, userId)).toBe(0);
		}
		expect(await countOf(mount, "password_credential", userId)).toBe(1);
		expect(await countOf(mount, "session", userId)).toBe(1);
	});
});

describe("a confirmed account with a second factor", () => {
	it("keeps its password and sessions while a magic link waits for the second factor", async () => {
		const { mount } = await mountWith("confirmedmailbox", {
			trusted: false,
			claims: { email: "elsewhere@example.com" },
		});
		const signUpCookie = requireSessionCookie(
			await post(mount, "/sign-up", { email: OWNER, password: PASSWORD }),
		);
		const cookie = requireSessionCookie(
			await post(
				mount,
				"/email/redeem-verification",
				{ token: lastTokenOf(mount, "email_verification") },
				signUpCookie,
			),
		);
		const started = await post(mount, "/factor/totp/enroll/start", {}, cookie);
		const { secretBase32 } = (await started.json()) as { secretBase32: string };
		const code = totpCodeForStep(secretBytesOfBase32(secretBase32), timeStepAt(new Date()));
		const finished = await post(mount, "/factor/totp/enroll/finish", { code }, cookie);
		expect([started.status, finished.status]).toStrictEqual([200, 200]);
		//the enrolment replaced the session it was finished in (S-FIX-9)
		const enrolled = requireSessionCookie(finished);
		const userId = await userIdOf(mount);
		const sessionsBefore = await countOf(mount, "session", userId);

		const redeemed = await ownerRedeemsAMagicLink(mount);

		expect(((await redeemed.json()) as { status: string }).status).toBe("second_factor_required");
		expect(await countOf(mount, "password_credential", userId)).toBe(1);
		expect(await countOf(mount, "session", userId)).toBe(sessionsBefore);
		expect(await readsAnAccount(mount, enrolled)).toBe(true);
	});
});
