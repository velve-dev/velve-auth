import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { postTo } from "./flows-fixtures.js";
import { openRecoveryBench, type RecoveryBench, signUp } from "./passkey-recovery-fixtures.js";

//whoever asked for a link may be why the account was disabled, so none mailed before redeems after the enable

let bench: RecoveryBench;

beforeAll(async () => {
	bench = await openRecoveryBench("disable_retires_links");
}, 60_000);

afterAll(async () => {
	await bench.close();
});

beforeEach(() => {
	bench.sent.length = 0;
	bench.waitingPeriod = 60;
});

describe("user.disable then user.enable", () => {
	it("retires a sign-in link mailed before the disable", async () => {
		const account = await signUp(bench);
		const requested = await bench.handler(
			postTo("/sign-in/magic-link/request", { email: account.email }),
		);
		expect(requested.status).toBe(204);
		const link = bench.sent.find(
			(message) => message.kind === "magic_link" && message.to === account.email,
		);
		if (link?.kind !== "magic_link") {
			throw new Error("no sign-in link was mailed");
		}

		await bench.auth.user.disable({ userId: account.userId, reason: "suspected takeover" });
		await bench.auth.user.enable({ userId: account.userId });

		const redeemed = await bench.handler(
			postTo("/sign-in/magic-link/redeem", { token: link.token }),
		);

		expect(redeemed.status).not.toBe(200);
	});
});
