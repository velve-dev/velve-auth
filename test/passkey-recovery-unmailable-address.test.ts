import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mintArtefact } from "../src/core/flows/artefact.js";
import { testKeyProvider } from "./auth-fixtures.js";
import {
	countOf,
	errorCodeOf,
	generateCodes,
	openRecoveryBench,
	type RecoveryBench,
	registerPasskey,
	signUp,
	startRecovery,
} from "./passkey-recovery-fixtures.js";

//a recovery whose started notice cannot reach the owner gives the owner no chance to stop it
const keys = testKeyProvider();
let bench: RecoveryBench;

beforeAll(async () => {
	bench = await openRecoveryBench("passkey_recovery_unmailable", { keys });
});

afterAll(() => bench.close());

//a 2.x sign-up could store an address a 3.0 request refuses, and a link mailed before the upgrade still names it
async function storeAddress(userId: string, address: string): Promise<void> {
	await bench.migrated.connection.query(
		`UPDATE ${bench.migrated.schema}.user SET email = $2 WHERE id = $1`,
		[userId, address],
	);
	await bench.reseal(userId);
}

async function linkMintedFor(userId: string, address: string): Promise<string> {
	const minted = await bench.migrated.connection.transaction((transaction) =>
		mintArtefact(
			transaction,
			{ schema: bench.migrated.schema, keys },
			{ purpose: "passkey_recovery", subject: { userId }, accountEmail: address },
		),
	);
	return minted.token;
}

describe("a passkey recovery for an account whose stored address cannot be mailed", () => {
	it.each([
		["list syntax", (n: number) => `owner-${n}@example.com,other@example.com`],
		["a leading hyphen", (n: number) => `-owner-${n}@example.com`],
	])(
		"refuses the start for an address with %s and spends neither the link nor a code",
		async (_case, addressOf) => {
			const account = await signUp(bench);
			const [code] = await generateCodes(bench, account);
			await registerPasskey(bench, account);
			const address = addressOf(Date.now());
			await storeAddress(account.userId, address);
			const token = await linkMintedFor(account.userId, address);
			const sentBefore = bench.sent.length;
			const tokensBefore = await countOf(bench, "one_time_token", account.userId);

			const answer = await startRecovery(bench, token, code ?? "");

			expect(answer.status).toBe(400);
			expect(await errorCodeOf(answer)).toBe("passkey_recovery_failed");
			expect(await countOf(bench, "recovery_code", account.userId)).toBe(10);
			expect(await countOf(bench, "one_time_token", account.userId)).toBe(tokensBefore);
			expect(bench.sent.slice(sentBefore)).toStrictEqual([]);
		},
	);
});
