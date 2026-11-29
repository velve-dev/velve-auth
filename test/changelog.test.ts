import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

function readFromRoot(path: string): string {
	return readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
}

const { version } = JSON.parse(readFromRoot("package.json")) as { version: string };
const changelog = readFromRoot("CHANGELOG.md");

const releaseHeadings = [...changelog.matchAll(/^## \[([^\]]+)\] - (\d{4}-\d{2}-\d{2})$/gm)].map(
	(match) => String(match[1]),
);

function sectionOf(release: string): string {
	const start = changelog.indexOf(`## [${release}]`);
	const end = changelog.indexOf("\n## [", start + 1);
	if (start < 0) {
		throw new Error(`the changelog has no section for ${release}`);
	}
	return changelog.slice(start, end < 0 ? undefined : end);
}

describe("the changelog", () => {
	it("opens with the version package.json states", () => {
		expect(releaseHeadings[0]).toBe(version);
	});

	it("links every release heading to its comparison or tag", () => {
		const unlinked = releaseHeadings.filter(
			(release) => !changelog.includes(`\n[${release}]: https://github.com/velve-dev/velve-auth/`),
		);

		expect(releaseHeadings.length).toBeGreaterThanOrEqual(4);
		expect(unlinked).toStrictEqual([]);
	});

	it.each([
		"@velve/auth/postgres-js",
		"@velve/auth/neon",
		"@velve/auth/import",
		"findByEmail",
		"pending.cancel",
		"session.cookieName",
		"beforeSessionRevoke",
		"absoluteTimeout",
		"state-mac",
		"token-mac",
		"sealSecurityState",
	])("names %s among the 2.0.0 changes", (name) => {
		expect(sectionOf("2.0.0")).toContain(name);
	});
});
