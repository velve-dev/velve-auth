import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { chunksOf } from "./source-text.mjs";

const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));

const DECISIONS = "docs/decisions";

/** Every identifier anywhere in a comment is checked, so nesting and line breaks hide none. */
const IDENTIFIER = /\b(S-[A-Z]+-\d+|E-\d+|L-\d+)\b/g;
/** A bracket that opens like a citation and holds nothing this scan can resolve. */
const BRACKETED_CANDIDATE = /\(([SEL]-[^()\s]*)\)/g;
const WHOLE_IDENTIFIER = /^(?:S-[A-Z]+-\d+|[EL]-\d+)$/;

/** An id is defined by a line of the decisions file that starts with it, whether as a list item,
 * a heading or in backticks or bold. */
const DEFINITION = /^[\s>*#-]*[`*]*((?:S-[A-Z]+-\d+|[EL]-\d+))\b/gm;

function read(path) {
	return readFileSync(`${repositoryRoot}/${path}`, "utf8");
}

/** E-01 and E-1 name the same decision, and S-TIM-01 and S-TIM-1 the same requirement, so numbers
 * are compared and not spellings. */
function canonical(identifier) {
	return identifier.replace(/\d+$/, (number) => String(Number(number)));
}

/** Every Markdown file of the folder is read, so an id moved from one file to another stays defined. */
function decisionFiles() {
	if (!existsSync(`${repositoryRoot}/${DECISIONS}`)) {
		console.error(`Decision references cannot be checked: ${DECISIONS}/ does not exist.`);
		process.exit(1);
	}
	const files = readdirSync(`${repositoryRoot}/${DECISIONS}`)
		.filter((name) => name.endsWith(".md"))
		.map((name) => `${DECISIONS}/${name}`);
	if (files.length === 0) {
		console.error(`Decision references cannot be checked: ${DECISIONS}/ holds no Markdown file.`);
		process.exit(1);
	}
	return files;
}

function definedIdentifiers() {
	return new Set(
		decisionFiles().flatMap((path) =>
			[...read(path).matchAll(DEFINITION)].map((m) => canonical(m[1])),
		),
	);
}

function sourceFiles() {
	const listed = execFileSync(
		"git",
		["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "src"],
		{ cwd: repositoryRoot, encoding: "utf8" },
	);
	return listed
		.split("\0")
		.filter((path) => path.endsWith(".ts") && !path.includes(".test."))
		.filter((path) => existsSync(`${repositoryRoot}/${path}`));
}

function lineAt(source, offset) {
	return source.slice(0, offset).split("\n").length;
}

/** Only comment text is read, so an identifier inside a string or an error message is not a citation. */
function referencesIn(path) {
	const source = read(path);
	const citations = [];
	const malformed = [];
	let offset = 0;
	for (const chunk of chunksOf(source)) {
		if (chunk.kind === "comment") {
			for (const match of chunk.text.matchAll(IDENTIFIER)) {
				const line = lineAt(source, offset + match.index);
				citations.push({ path, line, identifier: match[1] });
			}
			for (const match of chunk.text.matchAll(BRACKETED_CANDIDATE)) {
				if (!WHOLE_IDENTIFIER.test(match[1])) {
					malformed.push({ path, line: lineAt(source, offset + match.index), text: match[0] });
				}
			}
		}
		offset += chunk.text.length;
	}
	return { citations, malformed };
}

const files = sourceFiles();
const defined = definedIdentifiers();

/** Each of these looks exactly like a tree whose every citation resolves. */
if (files.length === 0) {
	console.error("Decision references cannot be checked: no source file was read.");
	process.exit(1);
}
if (defined.size === 0) {
	console.error(
		`Decision references cannot be checked: no file in ${DECISIONS}/ defines an identifier.`,
	);
	process.exit(1);
}

const references = files.map(referencesIn);
const citations = references.flatMap((found) => found.citations);
const malformed = references.flatMap((found) => found.malformed);
if (citations.length === 0) {
	console.error("Decision references cannot be checked: no comment in src/ cites anything.");
	process.exit(1);
}

const dead = citations.filter(({ identifier }) => !defined.has(canonical(identifier)));

if (malformed.length > 0) {
	console.error("A comment brackets something shaped like a citation that is not an identifier:");
	for (const { path, line, text } of malformed) console.error(`  ${path}:${line} — ${text}`);
	console.error("A citation is one S-CLASS-n, E-n or L-n identifier in parentheses.");
	process.exit(1);
}

if (dead.length > 0) {
	console.error("A comment cites an identifier that no document defines:");
	for (const { path, line, identifier } of dead) console.error(`  ${path}:${line} — ${identifier}`);
	console.error(`Every cited identifier needs a line in a file of ${DECISIONS}/.`);
	process.exit(1);
}

console.log(
	`decision refs: ${citations.length} citations in ${files.length} files, every one defined (${defined.size} identifiers)`,
);
