import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
	countOf,
	generateCodes,
	newAuthenticator,
	openRecoveryBench,
	type RecoveryBench,
	recoverTo,
	signInWithPasskey,
	signUp,
	waitSeconds,
} from "./passkey-recovery-fixtures.js";

//whoever began a recovery may be why the account was disabled, so none waiting completes after the enable

let bench: RecoveryBench;

beforeAll(async () => {
	bench = await openRecoveryBench("disable_withdraws_recovery");
}, 60_000);

afterAll(async () => {
	await bench.close();
});

beforeEach(() => {
	bench.sent.length = 0;
	bench.waitingPeriod = 60;
});

describe("user.disable then user.enable", () => {
	it("withdraws a passkey recovery that was waiting out its period", async () => {
		const account = await signUp(bench);
		const [code] = await generateCodes(bench, account);
		bench.waitingPeriod = 1;
		const attackers = await newAuthenticator();
		expect((await recoverTo(bench, account, code ?? "", attackers)).status).toBe(200);

		await bench.auth.user.disable({ userId: account.userId, reason: "suspected takeover" });
		await bench.auth.user.enable({ userId: account.userId });
		await waitSeconds(1.2);

		const signedIn = await signInWithPasskey(bench, attackers);

		expect(signedIn.status).toBe(401);
		expect(await countOf(bench, "password_credential", account.userId)).toBe(1);
	}, 30_000);
});
