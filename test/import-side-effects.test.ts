import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";

const run = promisify(execFile);
const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));
const usage = readFileSync(`${repositoryRoot}docs/guide/02-usage.md`, "utf8");

interface GlobalChanges {
	reflect: string[];
	globals: string[];
}

/** What importing one built entry point adds to `Reflect` and to `globalThis`, read in a process
 * of its own so that nothing this suite loaded first is counted. */
async function changesFromImporting(entry: string): Promise<GlobalChanges> {
	const path = fileURLToPath(new URL(`../dist/${entry}.mjs`, import.meta.url));
	const probe = `
		const reflect = Object.getOwnPropertyNames(Reflect);
		const globals = Object.getOwnPropertyNames(globalThis);
		await import(${JSON.stringify(path)});
		process.stdout.write(JSON.stringify({
			reflect: Object.getOwnPropertyNames(Reflect).filter((name) => !reflect.includes(name)).sort(),
			globals: Object.getOwnPropertyNames(globalThis).filter((name) => !globals.includes(name)).sort(),
		}));
	`;
	const { stdout } = await run(process.execPath, ["--input-type=module", "-e", probe]);
	return JSON.parse(stdout) as GlobalChanges;
}

/** The note in docs/guide/02-usage.md, the paragraph that starts with the import of the package. */
function importNote(): string {
	const start = usage.indexOf("Importing `@velve/auth` changes the process");
	expect(
		start,
		"docs/guide/02-usage.md has no note on what importing the package changes",
	).toBeGreaterThan(-1);
	return usage.slice(start, usage.indexOf("\n\n", start)).replace(/\s+/g, " ");
}

/**
 * @simplewebauthn/server pulls in @peculiar/x509, which loads reflect-metadata and tslib when the
 * main entry is imported, so importing the library adds to the process-wide `Reflect` and
 * `globalThis` before any application code runs. The dependency stays, so what it changes is stated
 * in the usage guide, and this case holds that statement to what an import actually does.
 */
describe("the usage guide states what importing the package changes in the process", () => {
	it("states how many members importing the main entry adds to Reflect", async () => {
		const { reflect } = await changesFromImporting("index");

		expect(reflect.length).toBeGreaterThan(0);
		expect(importNote()).toContain(`adds ${reflect.length} metadata functions to \`Reflect\``);
	});

	it("states how many helpers importing the main entry adds to globalThis, and their shape", async () => {
		const { globals } = await changesFromImporting("index");

		expect(globals.filter((name) => !name.startsWith("__"))).toStrictEqual([]);
		expect(importNote()).toContain(
			`adds ${globals.length} helpers named \`__…\` to \`globalThis\``,
		);
	});

	it.each(["http", "client", "pg", "schema", "testing"])(
		"changes nothing global when %s is imported, as the note says",
		async (entry) => {
			expect(await changesFromImporting(entry)).toStrictEqual({ reflect: [], globals: [] });
			expect(importNote()).toContain("The other entry points change neither.");
		},
	);
});
