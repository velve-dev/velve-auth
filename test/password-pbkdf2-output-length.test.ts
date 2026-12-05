import { describe, expect, it } from "vitest";
import { encodeStandardBase64 } from "../src/core/password/base64.js";
import { MAXIMUM_STORED_PBKDF2_ITERATIONS } from "../src/core/password/limits.js";
import { type PhcString, parsePhc } from "../src/core/password/phc.js";
import { readPbkdf2 } from "../src/core/password/verifiers/pbkdf2.js";

//pbkdf2 runs its iterations once per output block, so the output length multiplies the capped cost
function storedWith(digest: "sha256" | "sha512", outputBytes: number): PhcString {
	const salt = encodeStandardBase64(new Uint8Array(16));
	const hash = encodeStandardBase64(new Uint8Array(outputBytes));
	const parsed = parsePhc(
		`$pbkdf2-${digest}$i=${MAXIMUM_STORED_PBKDF2_ITERATIONS}$${salt}$${hash}`,
	);
	if (parsed === null) {
		throw new Error("the test hash did not parse");
	}
	return parsed;
}

describe("a stored PBKDF2 hash", () => {
	it.each([
		["sha256", 32],
		["sha512", 64],
	] as const)("is read with a %s output of one block (%i bytes)", (digest, bytes) => {
		expect(readPbkdf2(storedWith(digest, bytes))).not.toBeNull();
	});

	it.each([
		["sha256", 33],
		["sha512", 65],
		["sha256", 1024 * 1024],
	] as const)("is refused with a %s output of %i bytes, longer than one block", (digest, bytes) => {
		expect(readPbkdf2(storedWith(digest, bytes))).toBeNull();
	});
});
