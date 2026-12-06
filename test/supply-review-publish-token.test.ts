import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));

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

/** Actions whose token input defaults to `${{ github.token }}`, so a job's write grant reaches them
 * with nothing in the step naming it. */
const TAKES_THE_TOKEN_BY_DEFAULT =
	/uses: (actions\/checkout|actions\/setup-node|actions\/download-artifact)@/g;

/**
 * The repository token is meant to reach the tag push and nothing else. A job-level
 * `contents: write` makes the job's GITHUB_TOKEN writable, and checkout, setup-node and
 * download-artifact each receive that token through their default input, in the same job that can
 * mint the OIDC token npm accepts.
 */
describe("only the tag push holds a token that can write to the repository", () => {
	const publish = readFileSync(`${repositoryRoot}.github/workflows/publish.yml`, "utf8");

	it("runs no action that is handed the write token by default in a job granting contents: write", () => {
		const exposed = [...jobsOf(publish)]
			.filter(([, job]) => /^\s+contents: write$/m.test(job))
			.flatMap(([name, job]) =>
				[...job.matchAll(TAKES_THE_TOKEN_BY_DEFAULT)].map((match) => `${name}: ${match[1]}`),
			);

		expect(exposed).toStrictEqual([]);
	});

	it("never grants contents: write to the job that can mint the npm token", () => {
		const both = [...jobsOf(publish)]
			.filter(([, job]) => /^\s+id-token: write$/m.test(job) && /^\s+contents: write$/m.test(job))
			.map(([name]) => name);

		expect(both).toStrictEqual([]);
	});
});
