import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));
const publish = readFileSync(`${repositoryRoot}.github/workflows/publish.yml`, "utf8");

function jobsOf(source: string): Map<string, string> {
	const body = source.slice(source.indexOf("\njobs:\n"));
	const headings = [...body.matchAll(/^ {2}([A-Za-z0-9_-]+):$/gm)];
	return new Map(
		headings.map((heading, index) => [
			String(heading[1]),
			body
				.slice(heading.index, headings[index + 1]?.index ?? body.length)
				.replace(/^\s*#.*$/gm, ""),
		]),
	);
}

function needsOf(job: string): string[] {
	const listed = /^\s+needs: \[([^\]]*)\]$/m.exec(job)?.[1] ?? /^\s+needs: (\S+)$/m.exec(job)?.[1];
	return (listed ?? "")
		.split(",")
		.map((name) => name.trim())
		.filter(Boolean);
}

/**
 * The tag job waits for the whole publish job, and the publish job ends with the registry check,
 * which polls for fifteen minutes and fails on a slow registry. A version that npm accepted is then
 * left without its tag, and re-running the failed jobs repeats `npm publish`, which npm refuses
 * for a version it already has, so the tag job is never reached again.
 */
describe("a version npm accepted is tagged whatever the check after it says", () => {
	it("does not make the tag wait for the registry check", () => {
		const jobs = jobsOf(publish);
		const tag = jobs.get("tag");

		expect(tag).toBeDefined();
		const gating = needsOf(String(tag)).filter((name) =>
			String(jobs.get(name)).includes("check-published-version"),
		);

		expect(gating).toStrictEqual([]);
	});
});
