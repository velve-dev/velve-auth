import { describe, expect, it } from "vitest";
import { defineRoute } from "../src/core/http/route.js";
import { object, string } from "../src/core/http/validators.js";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { createHarness, requestTo } from "./http-fixtures.js";

/**
 * An unexpected error's message can carry text the caller chose, such as a driver error that
 * quotes the value it refused. The log line for it says a fixed text, the error class and, where
 * the error has one, its code; never the message and never the stack, which starts with it.
 */

const CALLER_TEXT = "caller-chosen\r\nlevel=error forged line";

class DriverError extends Error {
	override readonly name = "DriverError";
	readonly code = "22P05";
}

function routeThrowing(error: (value: string) => Error) {
	return defineRoute({
		name: "test.throwing",
		method: "POST",
		path: "/test/throwing",
		input: object({ value: string() }),
		errors: [] as const,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: { perIpAddress: "none", perAccount: "none" },
		handler: async (input) => {
			throw error(input.value);
		},
	});
}

async function logAfterThrowing(error: (value: string) => Error) {
	const { environment, logs } = createHarness({ routes: [routeThrowing(error)] });
	const handler = toWebHandler({ http: environment }, { connectionAddress: () => "192.0.2.1" });
	const answer = await handler(requestTo("/test/throwing", { body: { value: CALLER_TEXT } }));
	expect(answer.status).toBe(500);
	return logs;
}

describe("the log line of an unhandled error", () => {
	it("names the class and holds none of the caller's text", async () => {
		const logs = await logAfterThrowing((value) => new TypeError(`cannot read ${value}`));
		expect(logs).toHaveLength(1);
		expect(logs[0]?.level).toBe("error");
		expect(logs[0]?.fields).toEqual({
			route: "test.throwing",
			reason: "unhandled_exception",
			errorClass: "TypeError",
			stackFrames: expect.any(Array),
		});
		expect(JSON.stringify(logs)).not.toContain("caller-chosen");
	});

	it("names the error's own code where it has one", async () => {
		const logs = await logAfterThrowing((value) => new DriverError(`invalid value ${value}`));
		expect(logs[0]?.fields).toEqual({
			route: "test.throwing",
			reason: "unhandled_exception",
			errorClass: "DriverError",
			errorCode: "22P05",
			stackFrames: expect.any(Array),
		});
		expect(JSON.stringify(logs)).not.toContain("caller-chosen");
	});

	it("drops a name or a code that could carry the caller's text", async () => {
		const logs = await logAfterThrowing((value) => {
			const error = new Error("refused");
			error.name = value;
			Object.assign(error, { code: value });
			return error;
		});
		expect(logs[0]?.fields).toEqual({
			route: "test.throwing",
			reason: "unhandled_exception",
			errorClass: "unnamed",
			stackFrames: expect.any(Array),
		});
	});

	it("keeps the stack's frames and none of the message's lines, even ones dressed as frames", async () => {
		const logs = await logAfterThrowing(
			(value) => new Error(`refused ${value}\n    at forged (caller-chosen.js:1:1)`),
		);
		const frames = logs[0]?.fields?.stackFrames as readonly string[];
		expect(frames.length).toBeGreaterThan(0);
		for (const frame of frames) {
			expect(frame).toMatch(/^at /);
		}
		expect(frames.join("\n")).toContain("unhandled-error-log.test.ts");
		expect(JSON.stringify(logs)).not.toContain("caller-chosen");
		expect(JSON.stringify(logs)).not.toContain("forged");
	});
});
