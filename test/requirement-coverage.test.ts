import { describe, expect, it } from "vitest";
import { decisionFile } from "./decision-files.js";
import { testFilesOtherThan, testSuiteCitations } from "./requirement-citations.js";

const decisions = decisionFile("security-requirements.md");

const REQUIREMENTS_HEADING = "# Security requirements";
//the requirements are grouped under second-level headings, so only another chapter ends them
const NEXT_HEADING = "\n# ";

const REQUIREMENT_LINE = /^- \*\*(S-[A-Z]+-\d+)\*\* — /gm;

class UnreadableDecisionsError extends Error {
	constructor(what: string) {
		super(`cannot read docs/decisions/security-requirements.md: ${what}`);
		this.name = "UnreadableDecisionsError";
	}
}

/**
 * A scan over the whole file would report the same emptiness for a renamed heading as for a
 * section that genuinely states nothing, so the bounds are looked up rather than assumed.
 */
function section(opening: string): string {
	const start = decisions.indexOf(opening);
	if (start < 0) {
		throw new UnreadableDecisionsError(`no heading reads ${opening}`);
	}
	const end = decisions.indexOf(NEXT_HEADING, start + opening.length);
	return decisions.slice(start, end < 0 ? undefined : end);
}

function statedRequirements(): string[] {
	const body = section(REQUIREMENTS_HEADING);
	const stated = [...body.matchAll(REQUIREMENT_LINE)].map((match) => String(match[1]));
	if (stated.length === 0) {
		throw new UnreadableDecisionsError(`${REQUIREMENTS_HEADING} states no requirement`);
	}
	return [...new Set(stated)].sort();
}

/**
 * A requirement no test file so much as names, with the reason it is not named. The list is exact:
 * a requirement that gains a citation fails here until its line is removed, so a reason cannot
 * outlive the state it describes. A line here is a reported finding, never a permission.
 */
const NAMED_BY_NO_TEST: ReadonlyMap<string, string> = new Map([
	[
		"S-REDIR-1",
		"T-REDIR-1 counts redirect-carrying fields of the route declarations that are typed `string` and requires zero. The requirement itself is met: `acceptedRedirectPath` refuses a URL at run time and `test/oauth-redirect-corpus.test.ts` drives a corpus at it. A typing that satisfies the census and 3.15 B.1 at once exists and was built: unbranding `RedirectPath` inside `ServerMethodOf` and `ClientMethodOf`, after which the declaration resolves to `Validator<RedirectPath | undefined>` and the method parameter resolves to `string`. What excludes it is 3.15 D.2, which allows exactly one difference between a route declaration and its signatures and gives `caller` as the one that makes it; the unbranding introduces a second, across the whole surface. That reading of D.2 is a ruling on German prose and not an `S-` requirement, and if it is wrong the case can be met by that shape; settling it belongs to a `specfix` pass and not to this list. Reported rather than built (E-1335, E-1337, E-1343).",
	],
]);

describe("the requirements in docs/decisions/security-requirements.md", () => {
	it("are read from their own section", () => {
		expect(statedRequirements().length).toBeGreaterThan(100);
	});

	it("refuses to answer when the requirements section cannot be found", () => {
		expect(() => section("# Something Else Entirely")).toThrow(UnreadableDecisionsError);
	});
});

describe("no stated requirement goes unnamed by the test suite", () => {
	it("reads citations out of more than one test file, so an empty result is a finding", () => {
		const files = testFilesOtherThan(import.meta.url);
		const citations = testSuiteCitations(files);

		expect(files.length).toBeGreaterThan(1);
		expect(citations.size).toBeGreaterThan(1);
	});

	it("names every requirement except the ones listed here with a reason", () => {
		const stated = statedRequirements();
		const cited = testSuiteCitations(testFilesOtherThan(import.meta.url));
		const unnamed = stated.filter((requirement) => !cited.has(requirement));

		expect(unnamed).toEqual([...NAMED_BY_NO_TEST.keys()].sort());
	});

	it("lists no requirement that a test does name, so a stale reason cannot survive", () => {
		const cited = testSuiteCitations(testFilesOtherThan(import.meta.url));
		const stale = [...NAMED_BY_NO_TEST.keys()].filter((requirement) => cited.has(requirement));

		expect(stale).toEqual([]);
	});

	it("gives every listed requirement a reason and lists nothing docs/decisions/ does not state", () => {
		const stated = new Set(statedRequirements());
		const listed = [...NAMED_BY_NO_TEST];

		expect(listed.filter(([, reason]) => reason.trim() === "")).toEqual([]);
		expect(listed.filter(([requirement]) => !stated.has(requirement)).map(([id]) => id)).toEqual(
			[],
		);
	});
});
