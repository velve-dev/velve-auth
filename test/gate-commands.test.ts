import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));
const workflow = readFileSync(`${repositoryRoot}/.github/workflows/ci.yml`, "utf8");
const release = readFileSync(`${repositoryRoot}/.github/workflows/release.yml`, "utf8");
const publish = readFileSync(`${repositoryRoot}/.github/workflows/publish.yml`, "utf8");
const manifest = JSON.parse(readFileSync(`${repositoryRoot}/package.json`, "utf8")) as {
	scripts: Record<string, string>;
};

/** Run by a person and by no workflow: the formatter and the release tier check. Run by publish.yml:
 * the gate itself and the registry check. Run by release.yml: the two scheduled tiers, the tag check
 * and the dist-tag derivation. */
const RUN_BY_A_PERSON = ["format", "check:release-tier"];
const RUN_BY_THE_PUBLISH_WORKFLOW = ["gate", "check:published-version"];
const RUN_BY_THE_RELEASE_WORKFLOW = [
	"test:nightly",
	"test:release",
	"check:release-tag",
	"release-dist-tag",
];
/** The one pnpm invocation in the workflow that is not a gate step. */
const CI_SETUP = ["install"];

/** Anchored to the start of a YAML scalar, and reading the script name rather than searching
 * for it: `workflow.includes("run: pnpm test")` is satisfied by a step commented out and by
 * `run: pnpm test:release`, and both of those remove the step from CI while staying green. */
const WORKFLOW_STEP = /^[ \t]*(?:- )?run: pnpm (?:run )?([\w:-]+)/gm;

function invoked(script: string): string[] {
	return [...script.matchAll(/\bpnpm ([\w:-]+)/g)].map((match) => String(match[1]));
}

const NODE_STEP = /^[ \t]*(?:- )?run: (node tools\/[\w.-]+\.mjs)\b/gm;

function scriptsRunByNode(source: string): string[] {
	return [...source.matchAll(NODE_STEP)].flatMap((match) =>
		Object.entries(manifest.scripts)
			.filter(([, body]) => body === match[1])
			.map(([name]) => name),
	);
}

const gateSteps = invoked(manifest.scripts.gate ?? "");
const sorted = (names: string[]) => [...new Set(names)].sort();

describe("the gate's command lists", () => {
	it("reads a gate script that is more than one step", () => {
		expect(gateSteps.length).toBeGreaterThan(5);
	});

	it("resolves every listed command to a script that exists", () => {
		const unresolved = sorted(gateSteps).filter((name) => manifest.scripts[name] === undefined);
		expect(unresolved).toEqual([]);
	});

	it("resolves every check to the file it runs", () => {
		const missing = Object.entries(manifest.scripts)
			.filter(([name]) => name.startsWith("check:"))
			.map(([name, script]) => ({ name, path: script.replace(/^node /, "") }))
			.filter((check) => !existsSync(`${repositoryRoot}/${check.path}`))
			.map((check) => `${check.name} runs ${check.path}, which is not there`);
		expect(missing).toEqual([]);
	});

	// Every name §9 is allowed to carry beyond the gate's own steps says where it does run, and
	// the half of that answer naming a workflow is read out of the workflow. Without this the
	// exemption list is a hole in the comparison above: a name added to it is documented, exempt
	// from the gate, and run by nothing.
	it("runs in release.yml every command exempted on the grounds that the release runs it", () => {
		const invoked = [...release.matchAll(WORKFLOW_STEP)].map((match) => String(match[1]));

		expect(invoked.length).toBeGreaterThan(4);
		expect(RUN_BY_THE_RELEASE_WORKFLOW.filter((name) => !invoked.includes(name))).toEqual([]);
	});

	it("runs in publish.yml every command exempted on the grounds that the publish runs it", () => {
		const invoked = [
			...[...publish.matchAll(WORKFLOW_STEP)].map((match) => String(match[1])),
			...scriptsRunByNode(publish),
		];

		expect(RUN_BY_THE_PUBLISH_WORKFLOW.filter((name) => !invoked.includes(name))).toEqual([]);
	});

	// The gate script and CI are two statements of the same set, and CI is the one that blocks a
	// merge.
	it("runs in CI exactly the commands the gate script runs", () => {
		const inWorkflow = [...workflow.matchAll(WORKFLOW_STEP)].map((match) => String(match[1]));

		expect(sorted(inWorkflow)).toEqual(sorted([...gateSteps, ...CI_SETUP]));
	});

	// That no workflow runs the commands a person runs is assertable, and it is the claim that would be false if one were automated
	// and left in this half. What it does not establish is that anybody runs them at all.
	it("runs in no workflow the commands exempted on the grounds that a person runs them", () => {
		const automated = [
			...workflow.matchAll(WORKFLOW_STEP),
			...release.matchAll(WORKFLOW_STEP),
			...publish.matchAll(WORKFLOW_STEP),
		].map((match) => String(match[1]));

		expect(automated.length).toBeGreaterThan(4);
		expect(RUN_BY_A_PERSON.filter((name) => automated.includes(name))).toEqual([]);
	});
});
