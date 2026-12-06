import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const decisionsDirectory = fileURLToPath(new URL("../docs/decisions/", import.meta.url));

/**
 * Every Markdown file of docs/decisions, joined, so a test finds a line whichever file holds it.
 * A folder with no file would read as a log that states nothing, which every negative assertion
 * would accept, so it throws instead.
 */
export function decisionsText(): string {
	const files = readdirSync(decisionsDirectory)
		.filter((name) => name.endsWith(".md"))
		.sort();
	if (files.length === 0) {
		throw new Error(`no decision file in ${decisionsDirectory}`);
	}
	return files.map((name) => readFileSync(`${decisionsDirectory}${name}`, "utf8")).join("\n");
}

export function decisionFile(name: string): string {
	return readFileSync(`${decisionsDirectory}${name}`, "utf8");
}
