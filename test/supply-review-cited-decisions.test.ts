import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { decisionsText } from "./decision-files.js";

const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));
const decisions = decisionsText();
const defined = new Set(
	[...decisions.matchAll(/^- \*\*(E-\d+)\*\*/gm)].map((match) => String(match[1])),
);

/** check:decision-refs reads src alone, so a decision cited by a workflow or a tool can name an id
 * docs/decisions/ never defines. The merge with the public cleanup dropped the old log, and with
 * it the lines for the ids the supply-chain work cites. */
const CITING = [
	...readdirSync(`${repositoryRoot}.github/workflows`).map((name) => `.github/workflows/${name}`),
	...readdirSync(`${repositoryRoot}tools`)
		.filter((name) => name.endsWith(".mjs") && name !== "check-decision-refs.mjs")
		.map((name) => `tools/${name}`),
];

describe("every decision a workflow or a tool cites is in docs/decisions/", () => {
	it.each(CITING)("defines every decision %s cites", (path) => {
		const cited = [...readFileSync(`${repositoryRoot}${path}`, "utf8").matchAll(/\bE-\d+\b/g)].map(
			(match) => match[0],
		);

		expect([...new Set(cited)].filter((id) => !defined.has(id))).toStrictEqual([]);
	});
});
