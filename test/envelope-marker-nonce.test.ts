import { describe, expect, it } from "vitest";
import { encryptWithPurposeKey } from "../src/core/keys/envelope.js";
import { decryptBound } from "../src/core/keys/envelope-binding.js";
import { KeyError } from "../src/core/keys/errors.js";
import { testKeyRing } from "./totp-fixtures.js";

/**
 * An unbound ciphertext opens with a random nonce, so about one in 256 starts with 0x02, the bound
 * form's marker. Such a value must still be read where the unbound form is read, and refused where
 * it is not.
 */

const BOUND_FORM_MARKER = 0x02;
const SECRET = "12345678901234567890";
const keys = testKeyRing(2).providerAt(1, [1]);
const binding = {
	column: "totp_credential.secret_enc",
	owner: "00000000-0000-4000-8000-000000000001",
	row: "00000000-0000-4000-8000-000000000001",
} as const;

async function unboundValueOpeningWithTheMarker() {
	for (;;) {
		const sealed = await encryptWithPurposeKey(keys, "totp-enc", new TextEncoder().encode(SECRET));
		if (sealed.ciphertext[0] === BOUND_FORM_MARKER) {
			return sealed;
		}
	}
}

describe("an unbound value whose nonce opens with the bound form's marker", () => {
	it("reads back where the unbound form is still read", async () => {
		const stored = await unboundValueOpeningWithTheMarker();

		const plaintext = await decryptBound(keys, binding, stored, "readable");

		expect(new TextDecoder().decode(plaintext)).toBe(SECRET);
	});

	it("is refused where the unbound form is refused", async () => {
		const stored = await unboundValueOpeningWithTheMarker();

		const refusal = await decryptBound(keys, binding, stored, "refused").catch((cause) => cause);

		expect(refusal).toBeInstanceOf(KeyError);
		expect(["envelope_unbound", "authentication_failed"]).toContain(refusal.code);
	});
});
