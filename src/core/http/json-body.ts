import { VelveError } from "./error-map.js";

/** the names one open object has used so far, or an open array, which has none */
type OpenValue = Set<string> | "array";

function endOfString(text: string, opening: number): number {
	let index = opening + 1;
	while (text[index] !== '"') {
		index += text[index] === "\\" ? 2 : 1;
	}
	return index;
}

//a name is compared decoded, so an escape cannot spell one name twice
function isSecondUseOfAName(open: readonly OpenValue[], literal: string): boolean {
	const names = open.at(-1);
	if (!(names instanceof Set)) {
		return false;
	}
	const name = JSON.parse(literal) as string;
	if (names.has(name)) {
		return true;
	}
	names.add(name);
	return false;
}

interface Walk {
	readonly open: OpenValue[];
	nameExpected: boolean;
}

function stepOverStructure(walk: Walk, character: string): void {
	if (character === "{") {
		walk.open.push(new Set());
		walk.nameExpected = true;
	} else if (character === "[") {
		walk.open.push("array");
		walk.nameExpected = false;
	} else if (character === "}" || character === "]") {
		walk.open.pop();
		walk.nameExpected = false;
	} else if (character === ",") {
		walk.nameExpected = walk.open.at(-1) instanceof Set;
	}
}

//the text is valid json here, so a quote outside a string always opens one
function namesAFieldTwice(text: string): boolean {
	const walk: Walk = { open: [], nameExpected: false };
	for (let index = 0; index < text.length; index += 1) {
		const character = text[index] ?? "";
		if (character !== '"') {
			stepOverStructure(walk, character);
			continue;
		}
		const end = endOfString(text, index);
		if (walk.nameExpected && isSecondUseOfAName(walk.open, text.slice(index, end + 1))) {
			return true;
		}
		walk.nameExpected = false;
		index = end;
	}
	return false;
}

//json.parse keeps the last of two equal names where a proxy may read the first, so neither is chosen (E-3965)
export function parseJsonBody(text: string): unknown {
	let body: unknown;
	try {
		body = JSON.parse(text);
	} catch {
		throw new VelveError("invalid_input");
	}
	if (namesAFieldTwice(text)) {
		throw new VelveError("invalid_input");
	}
	return body;
}
