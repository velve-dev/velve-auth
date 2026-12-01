import { afterEach, describe, expect, it } from "vitest";
import type { NewAccountInput, OAuthConfig } from "../src/core/oauth/config.js";
import { type MountedAuth, mountAuth, mountAuthInMode, requestTo } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";
import { codeCarrying, createStubProvider, oauthConfigFor } from "./oauth-provider.js";

/**
 * A sign-in through a new provider identity whose address an existing account carries creates no
 * account, so it has nothing to ask the application to name and no username rule to apply: it
 * answers identity_link_required whatever the identity mode and whatever the application would
 * have contributed for a new account.
 */

const OWNER = "owner@example.com";
const PASSWORD = "the owner's long password";
const USERNAME_RULES = { minimumLength: 3, maximumLength: 32 };

const mounted: { connection: MountedAuth["connection"]; schema: string }[] = [];

afterEach(async () => {
	for (const instance of mounted.splice(0)) {
		await dropSchema(instance.connection, instance.schema);
		await instance.connection.close();
	}
});

type Handler = (request: Request) => Promise<Response>;

async function signInThroughTheProvider(handler: Handler): Promise<Response> {
	const started = await handler(
		requestTo("/sign-in/oauth/start", { body: { provider: "stubby" } }),
	);
	const body = (await started.json()) as {
		authorizationUrl: string;
		stateCookie: { value: string };
	};
	const url = new URL(body.authorizationUrl);
	const state = url.searchParams.get("state") ?? "";
	const code = codeCarrying(url.searchParams.get("nonce"));
	return handler(
		requestTo(`/sign-in/oauth/callback/stubby?code=${code}&state=${encodeURIComponent(state)}`, {
			method: "GET",
			cookie: `__Host-velve_oauth_state=${body.stateCookie.value}`,
		}),
	);
}

describe("a provider sign-in with an address an account already carries", () => {
	it("does not ask the application to name an account it will not create", async () => {
		const provider = await createStubProvider({
			claims: { sub: "a-new-subject", email: OWNER, email_verified: true },
		});
		const asked: NewAccountInput[] = [];
		const oauth: OAuthConfig = {
			...oauthConfigFor({ openIdConnect: false, trusted: true }),
			identifiersForNewAccount: (input) => {
				asked.push(input);
				return {};
			},
		};
		const auth = await mountAuth("oauthlinkreview", { oauth, fetch: provider.fetch });
		mounted.push(auth);
		await auth.handler(postTo("/sign-up", { email: OWNER, password: PASSWORD }));

		const answer = await signInThroughTheProvider(auth.handler);

		expect(await answer.json()).toMatchObject({ error: { code: "identity_link_required" } });
		expect(asked).toStrictEqual([]);
	});

	it("answers identity_link_required in mode username_email when no username is contributed", async () => {
		const provider = await createStubProvider({
			claims: { sub: "a-new-subject", email: OWNER, email_verified: true },
		});
		const auth = await mountAuthInMode<"username_email">(
			"oauthlinkreview",
			{ mode: "username_email", username: USERNAME_RULES },
			{ oauth: oauthConfigFor({ openIdConnect: false, trusted: true }), fetch: provider.fetch },
		);
		mounted.push(auth);
		const signedUp = await auth.handler(
			postTo("/sign-up", { email: OWNER, username: "owner", password: PASSWORD }),
		);
		expect(signedUp.status).toBe(200);

		const answer = await signInThroughTheProvider(auth.handler);

		expect(answer.status).toBe(409);
		expect(await answer.json()).toMatchObject({ error: { code: "identity_link_required" } });
	});
});
