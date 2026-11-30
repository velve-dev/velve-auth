import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ONE_TIME_TOKEN_PURPOSES } from "../src/core/token/purpose.js";

function decisionLineOf(id: string): string {
	const decisions = readFileSync(new URL("../docs/decisions.md", import.meta.url), "utf8");
	return decisions.split("\n").find((line) => line.startsWith(`- **${id}** — `)) ?? "";
}

describe("the decision line of the mailed passkey recovery token", () => {
	it("calls what the recovery mails a link, because the recovery code is one the account already holds", () => {
		const line = decisionLineOf("E-3762");

		expect(ONE_TIME_TOKEN_PURPOSES).toContain("passkey_recovery");
		expect(decisionLineOf("S-RACE-7")).toContain("The link and the recovery code");
		expect(line).not.toBe("");
		expect(line).not.toMatch(/mailed recovery code/i);
		expect(line).toMatch(/\blink\b/);
	});
});
