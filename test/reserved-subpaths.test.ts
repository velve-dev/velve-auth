import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));

/**
 * `@velve/auth/postgres-js`, `/neon` and `/import` were declared and exported nothing (E-2902), and
 * 2.0.0 removes them (E-3021).
 */
const REMOVED = ["postgres-js", "neon", "import"] as const;

function readFromRoot(file: string): string {
	return readFileSync(`${repositoryRoot}${file}`, "utf8");
}

describe("the three empty subpaths are gone (E-3021)", () => {
	it("are not exported by package.json", () => {
		const manifest = JSON.parse(readFromRoot("package.json")) as {
			exports: Record<string, unknown>;
		};

		for (const subpath of REMOVED) {
			expect(Object.keys(manifest.exports)).not.toContain(`./${subpath}`);
		}
	});

	it("are not built by tsdown", () => {
		const config = readFromRoot("tsdown.config.ts");

		for (const subpath of REMOVED) {
			expect(config).not.toContain(`src/${subpath}/`);
		}
	});

	it("have no source directory", () => {
		for (const subpath of REMOVED) {
			expect(existsSync(`${repositoryRoot}src/${subpath}`)).toBe(false);
		}
	});
});
