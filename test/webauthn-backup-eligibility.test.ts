import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	beginSecondFactor,
	createAccount,
	enrol,
	newAuthenticator,
	openWebAuthnFixture,
	type WebAuthnFixture,
} from "./webauthn-fixtures.js";

//backup eligibility is fixed when a credential is created, so an assertion that reports another one is not that credential (WebAuthn L3 7.2)
let fixture: WebAuthnFixture;

beforeAll(async () => {
	fixture = await openWebAuthnFixture("webauthn_backup_eligible");
});

afterAll(() => fixture.close());

async function storedBackupEligibility(credentialId: string): Promise<boolean | undefined> {
	const [row] = await fixture.connection.query<{ backup_eligible: boolean }>(
		`SELECT backup_eligible FROM ${fixture.schema}.webauthn_credential WHERE id = $1`,
		[credentialId],
	);
	return row?.backup_eligible;
}

describe("the backup eligibility of a passkey, fixed at registration", () => {
	it("refuses a passkey sign-in whose BE flag differs from the registered one", async () => {
		const account = await createAccount(fixture);
		const device = await newAuthenticator({ backupEligible: false, backupState: false });
		const { authenticator, credentialId } = await enrol(fixture, account, "security key", device);
		expect(await storedBackupEligibility(credentialId)).toBe(false);

		const started = await fixture.service.passkey.start();
		const attempt = fixture.service.passkey.finish({
			challengeToken: started.challengeToken,
			response: await authenticator.assert({
				challenge: started.challengeToken,
				flags: { backupEligible: true, backupState: true },
			}),
		});

		await expect(attempt).rejects.toBeDefined();
		expect(await storedBackupEligibility(credentialId)).toBe(false);
	});

	it("refuses a second-factor assertion whose BE flag differs from the registered one", async () => {
		const account = await createAccount(fixture);
		const device = await newAuthenticator({ backupEligible: true, backupState: true });
		const { authenticator, credentialId } = await enrol(fixture, account, "synced", device);
		const pending = await beginSecondFactor(fixture, account);

		const started = await fixture.service.authenticate.start({ pending });
		const attempt = fixture.service.authenticate.finish({
			pending,
			challengeToken: started.challengeToken,
			response: await authenticator.assert({
				challenge: started.challengeToken,
				flags: { backupEligible: false, backupState: false },
			}),
		});

		await expect(attempt).rejects.toBeDefined();
		expect(await storedBackupEligibility(credentialId)).toBe(true);
	});

	it("refuses an assertion without user presence", async () => {
		const account = await createAccount(fixture);
		const { authenticator } = await enrol(fixture, account, "phone");
		const started = await fixture.service.passkey.start();
		const attempt = fixture.service.passkey.finish({
			challengeToken: started.challengeToken,
			response: await authenticator.assert({
				challenge: started.challengeToken,
				flags: { userPresent: false },
			}),
		});
		await expect(attempt).rejects.toBeDefined();
	});
});
