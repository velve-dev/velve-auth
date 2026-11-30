import { describe, expect, it } from "vitest";
import { egressIn } from "../tools/egress.mjs";

const ELSEWHERE = "src/core/auth/instance.ts";

/**
 * Each line sends a request from an ordinary core module, outside the provider seam, with no
 * literal URL beside it. check:egress passes every one of them today.
 */
describe("check:egress names a network built-in reached without an import", () => {
	it.each([
		[
			"process.getBuiltinModule",
			'const { request } = process.getBuiltinModule("node:https");\nrequest({ host: target }).end(body);',
		],
		[
			"createRequire",
			'import { createRequire } from "node:module";\nconst { connect } = createRequire(import.meta.url)("net");',
		],
		[
			"a computed import specifier",
			'const { request } = await import("node:htt" + "ps");\nrequest({ host: target }).end(body);',
		],
		[
			"an import of a specifier held in a variable",
			'const name = "node:https";\nconst { request } = await import(name);',
		],
	])("names the built-in reached through %s", (_shape, planted) => {
		expect(egressIn(ELSEWHERE, planted)).not.toStrictEqual([]);
	});
});

describe("check:egress names fetch aliased or computed in every spelling", () => {
	it.each([
		[
			"a renaming destructure",
			"const { fetch: send } = globalThis;\nawait send(target, { body });",
		],
		["the global object aliased first", 'const g = globalThis;\nawait g["fe" + "tch"](target);'],
		["a comma expression", 'await (0, globalThis)["fe" + "tch"](target);'],
		["the Function constructor", 'await Function("return fe" + "tch")()(target);'],
	])("names a request made through %s", (_shape, planted) => {
		expect(egressIn(ELSEWHERE, planted)).not.toStrictEqual([]);
	});
});
