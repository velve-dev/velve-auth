import { describe, expect, it } from "vitest";
import { assertKeysAnswerForEveryPurpose } from "../src/core/auth/startup.js";
import type { KeyProvider } from "../src/core/keys/provider.js";
import { isEncryptionPurpose, KEY_PURPOSES, type KeyPurpose } from "../src/core/keys/purpose.js";

function filled(length: number, fill: number): Uint8Array<ArrayBuffer> {
	return new Uint8Array(length).fill(fill);
}

//every purpose gets distinct bytes, so only the length of the weakened one can refuse the start
function providerWith(weakened: KeyPurpose | null, weakBytes: number): KeyProvider {
	const keyOf = (purpose: KeyPurpose): Promise<CryptoKey> => {
		const bytes = filled(purpose === weakened ? weakBytes : 32, KEY_PURPOSES.indexOf(purpose) + 1);
		return isEncryptionPurpose(purpose)
			? crypto.subtle.importKey("raw", bytes, "AES-GCM", true, ["encrypt", "decrypt"])
			: crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, [
					"sign",
					"verify",
				]);
	};
	return {
		current: async (purpose) => ({ version: 1, key: await keyOf(purpose) }),
		byVersion: async (purpose, version) => (version === 1 ? keyOf(purpose) : null),
	};
}

describe("the start with a key provider of the application's own", () => {
	it("starts with a 32-byte key for every purpose", async () => {
		await expect(assertKeysAnswerForEveryPurpose(providerWith(null, 32))).resolves.toBeUndefined();
	});

	it.each([
		["password-enc", 16],
		["totp-enc", 24],
		["token-pepper", 4],
		["cookie-sig", 16],
	] as const)("refuses %s with a %i-byte key", async (purpose, bytes) => {
		await expect(
			assertKeysAnswerForEveryPurpose(providerWith(purpose, bytes)),
		).rejects.toMatchObject({ code: "keys_unusable" });
	});
});
