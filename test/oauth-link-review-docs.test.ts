import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SECURITY_OPTIONS } from "../src/core/auth/security-options.js";
import { decisionsText } from "./decision-files.js";

/**
 * The reading documents, the decisions file, the public weakening table and the comments say what
 * the code does once a provider identity is linked only from a session of its account and every
 * ID token's issuer is held to a stated one.
 */

function read(path: string): string {
	return readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
}

function commentAbove(path: string, declaration: string): string {
	const lines = read(path).split("\n");
	const at = lines.findIndex((line) => line.includes(declaration));
	expect(at).toBeGreaterThan(0);
	return lines[at - 1] ?? "";
}

function sectionOf(document: string, heading: string): string {
	const start = document.indexOf(heading);
	expect(start).toBeGreaterThanOrEqual(0);
	const next = document.indexOf("\n#", start + heading.length);
	return document.slice(start, next === -1 ? undefined : next);
}

describe("the usage guide on OAuth", () => {
	it("no longer says a sign-in joins an existing account automatically", () => {
		expect(read("docs/guide/02-usage.md")).not.toMatch(/joins an existing account\s+automatically/);
	});

	it("names identity_link_required and the link from a signed-in session as the way in", () => {
		expect(read("docs/guide/02-usage.md")).toContain("identity_link_required");
	});

	it("names the start refusal of a provider with a jwksUri and no issuer, and what to add", () => {
		const usage = read("docs/guide/02-usage.md");
		expect(usage).toContain("oauth_provider_issuer_missing");
	});
});

describe("the security guide on Microsoft sign-in", () => {
	const microsoft = sectionOf(read("docs/guide/04-security.md"), "### Microsoft sign-in");

	it("does not describe an automatic link that no longer exists", () => {
		expect(microsoft).not.toMatch(/[Aa]utomatic linking/);
	});

	it("says the ID token's iss is checked against the issuer its tid names", () => {
		expect(microsoft).toContain("tid");
		expect(microsoft).not.toContain("issuer is not checked");
	});
});

describe("the decisions file", () => {
	it("states S-LINK-2 as the link from the account's own session, not as an automatic link", () => {
		const line = decisionsText()
			.split("\n")
			.find((entry) => entry.startsWith("- **S-LINK-2**"));
		expect(line).toBeDefined();
		expect(line).not.toMatch(/automatic link/i);
	});

	it("keeps no rule for the automatic link the code no longer has", () => {
		const rules = decisionsText()
			.split("\n")
			.filter((entry) => /^- \*\*E-\d+\*\* — An automatic link/.test(entry));
		expect(rules).toStrictEqual([]);
	});
});

describe("the public weakening table", () => {
	it("does not call trustedProviders a condition of the removed automatic link", () => {
		const oauth = SECURITY_OPTIONS.find((row) => row.option === "oauth");
		expect(oauth?.weakenedBy).not.toMatch(/S-LINK-2|three conditions/);
	});
});

describe("comments the change added", () => {
	it("state what must hold above answerAnIdentifierTakenMeanwhile, without a 'so' clause", () => {
		const comment = commentAbove(
			"src/core/oauth/service.ts",
			"async function answerAnIdentifierTakenMeanwhile",
		);
		expect(comment).toMatch(/^\s*\/\//);
		expect(comment).not.toMatch(/\bso\b/);
	});

	it("state what must hold above DESCRIPTORS, without a 'so' clause", () => {
		const comment = commentAbove("src/core/oauth/providers.ts", "const DESCRIPTORS");
		expect(comment).toMatch(/^\s*\/\//);
		expect(comment).not.toMatch(/\bso\b/);
	});
});
