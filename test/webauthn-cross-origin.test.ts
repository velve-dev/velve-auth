import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ANY_CHANGE } from "./auth-fixtures.js";
import {
	createAccount,
	enrol,
	newAuthenticator,
	openWebAuthnFixture,
	type WebAuthnFixture,
} from "./webauthn-fixtures.js";

//a ceremony the browser ran inside a frame of another site is not one the configured origin ran
let fixture: WebAuthnFixture;

beforeAll(async () => {
	fixture = await openWebAuthnFixture("webauthn_cross_origin");
});

afterAll(() => fixture.close());

describe("a WebAuthn ceremony whose client data says crossOrigin", () => {
	it("is refused at a passkey sign-in", async () => {
		const account = await createAccount(fixture);
		const { authenticator } = await enrol(fixture, account, "phone");
		const started = await fixture.service.passkey.start();

		const refused = fixture.service.passkey.finish({
			challengeToken: started.challengeToken,
			response: await authenticator.assert({
				challenge: started.challengeToken,
				crossOrigin: true,
			}),
		});

		await expect(refused).rejects.toMatchObject({ reason: "origin_mismatch" });
	});

	it("is refused at a registration", async () => {
		const account = await createAccount(fixture);
		const device = await newAuthenticator();
		const started = await fixture.service.register.start({ actor: account, userName: "someone" });

		const refused = fixture.service.register.finish({
			change: ANY_CHANGE,
			actor: account,
			challengeToken: started.challengeToken,
			response: await device.attest({ challenge: started.challengeToken, crossOrigin: true }),
			label: "framed",
		});

		await expect(refused).rejects.toMatchObject({ reason: "origin_mismatch" });
	});

	it("is accepted when crossOrigin is false", async () => {
		const account = await createAccount(fixture);
		const { authenticator } = await enrol(fixture, account, "phone");
		const started = await fixture.service.passkey.start();

		const signedIn = await fixture.service.passkey.finish({
			challengeToken: started.challengeToken,
			response: await authenticator.assert({
				challenge: started.challengeToken,
				crossOrigin: false,
			}),
		});

		expect(signedIn.userId).toBe(account);
	});
});
