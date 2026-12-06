import { describe, expect, it } from "vitest";
import { encodeStandardBase64 } from "../src/core/password/base64.js";
import { MAXIMUM_STORED_PBKDF2_ITERATIONS } from "../src/core/password/limits.js";
import { type PhcString, parsePhc } from "../src/core/password/phc.js";
import { readPbkdf2 } from "../src/core/password/verifiers/pbkdf2.js";

//pbkdf2 runs its iterations once per output block, so what is capped is iterations times blocks
const BUDGET = MAXIMUM_STORED_PBKDF2_ITERATIONS;
const MEBIBYTE = 1024 * 1024;

function storedWith(
	digest: "sha256" | "sha512",
	iterations: number,
	outputBytes: number,
): PhcString {
	const salt = encodeStandardBase64(new Uint8Array(16));
	const hash = encodeStandardBase64(new Uint8Array(outputBytes));
	const parsed = parsePhc(`$pbkdf2-${digest}$i=${iterations}$${salt}$${hash}`);
	if (parsed === null) {
		throw new Error("the test hash did not parse");
	}
	return parsed;
}

describe("a stored PBKDF2 hash", () => {
	it.each([
		["sha256", BUDGET, 32],
		["sha512", BUDGET, 64],
		//the common import: PBKDF2-SHA256 with a 64-byte output at OWASP's 600,000 iterations
		["sha256", 600_000, 64],
		["sha256", BUDGET / 2, 64],
		["sha512", BUDGET / 4, 256],
	] as const)(
		"is read with %s, %i iterations and %i bytes of output",
		(digest, iterations, bytes) => {
			expect(readPbkdf2(storedWith(digest, iterations, bytes))).not.toBeNull();
		},
	);

	it.each([
		["sha256", BUDGET, 33],
		["sha512", BUDGET, 65],
		["sha256", BUDGET / 2 + 1, 64],
		["sha256", 62, MEBIBYTE],
		["sha256", 1000, MEBIBYTE],
	] as const)(
		"is refused with %s, %i iterations and %i bytes of output, over the budget",
		(digest, iterations, bytes) => {
			expect(readPbkdf2(storedWith(digest, iterations, bytes))).toBeNull();
		},
	);
});
