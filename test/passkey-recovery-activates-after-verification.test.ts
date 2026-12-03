import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { postTo } from "./flows-fixtures.js";
import {
	countOf,
	errorCodeOf,
	generateCodes,
	newAuthenticator,
	openRecoveryBench,
	type RecoveryBench,
	recoverTo,
	sessionResolves,
	signInWithPassword,
	signUp,
	waitSeconds,
	withSession,
} from "./passkey-recovery-fixtures.js";

/**
 * A recovery whose waiting period ended turns its held back passkey into the account's one way in
 * at that passkey's first sign-in. Only an assertion that verifies against the held passkey may
 * do that: whoever learns the credential id must not end the owner's password, other factors and
 * sessions by presenting an assertion that does not verify. A cancel that comes after the waiting
 * period is too late and activates the recovery as well, by design; it gives the account to no one
 * who lacks the held passkey.
 */

let bench: RecoveryBench;

beforeAll(async () => {
	bench = await openRecoveryBench("pkrecovery_verified");
}, 60_000);

afterAll(async () => {
	await bench.close();
});

async function passkeySignIn(
	assert: (challenge: string) => Promise<Record<string, unknown>>,
): Promise<Response> {
	const started = await bench.handler(postTo("/sign-in/passkey/start", {}));
	const { challengeToken } = (await started.json()) as { challengeToken: string };
	return bench.handler(
		postTo("/sign-in/passkey/finish", { challengeToken, response: await assert(challengeToken) }),
	);
}

/** held passkey, password, recovery codes and sessions of the account */
async function rowCounts(userId: string): Promise<number[]> {
	return Promise.all(
		["passkey_recovery", "password_credential", "recovery_code", "session"].map((table) =>
			countOf(bench, table, userId),
		),
	);
}

describe("a due passkey recovery activates only after its assertion verified", () => {
	it("leaves the account as it was for an assertion of the held passkey that does not verify", async () => {
		const account = await signUp(bench);
		const codes = await generateCodes(bench, account);
		bench.waitingPeriod = 1;
		const recovered = await newAuthenticator();
		const finished = await recoverTo(bench, account, codes[0] ?? "", recovered);
		expect(finished.status).toBe(200);
		await waitSeconds(1.2);
		const before = await rowCounts(account.userId);

		const forged = await passkeySignIn(
			async (challenge) =>
				(await recovered.assert({ challenge, signatureFault: "another-key" })) as unknown as Record<
					string,
					unknown
				>,
		);

		expect([forged.status, await errorCodeOf(forged)]).toStrictEqual([
			401,
			"webauthn_credential_rejected",
		]);
		expect(await rowCounts(account.userId)).toStrictEqual(before);
		expect(before.slice(0, 2)).toStrictEqual([1, 1]);
		expect((await signInWithPassword(bench, account.email)).status).toBe(200);
		expect(bench.sent.some((message) => message.kind === "passkey_recovery_completed")).toBe(false);

		const verified = await passkeySignIn(
			async (challenge) =>
				(await recovered.assert({ challenge })) as unknown as Record<string, unknown>,
		);

		expect(verified.status).toBe(200);
		expect(await countOf(bench, "passkey_recovery", account.userId)).toBe(0);
		expect(await countOf(bench, "password_credential", account.userId)).toBe(0);
		expect(await sessionResolves(bench, account.sessionToken)).toBe(false);
	}, 30_000);
});

describe("a cancel after the waiting period activates the due recovery (S-INTEG-12)", () => {
	it("hands the account to the held passkey and signs the cancelling session out", async () => {
		const account = await signUp(bench);
		const codes = await generateCodes(bench, account);
		bench.waitingPeriod = 1;
		const finished = await recoverTo(bench, account, codes[0] ?? "", await newAuthenticator());
		expect(finished.status).toBe(200);
		await waitSeconds(1.2);
		expect((await rowCounts(account.userId)).slice(0, 2)).toStrictEqual([1, 1]);

		const cancelled = await bench.handler(
			postTo("/passkey-recovery/cancel", {}, withSession(account.sessionToken)),
		);

		expect([cancelled.status, await errorCodeOf(cancelled)]).toStrictEqual([
			401,
			"session_required",
		]);
		expect(await rowCounts(account.userId)).toStrictEqual([0, 0, 0, 0]);
		expect(await countOf(bench, "webauthn_credential", account.userId)).toBe(1);
	}, 30_000);
});
