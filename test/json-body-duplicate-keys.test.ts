import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { defineRoute } from "../src/core/http/route.js";
import { object, unknownRecord } from "../src/core/http/validators.js";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { type MountedAuth, mountAuth, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { ALLOWED_ORIGIN, createHarness } from "./http-fixtures.js";

/**
 * The handler refuses a query or form name that arrives twice rather than choosing one of its
 * values (S-OWNER-6). A JSON body that names one field twice in the same object, at any depth, is
 * the same contradiction: `JSON.parse` keeps the last value while a proxy or the application may
 * read the first, so the body is refused as invalid_input.
 */

const UNLIMITED = { capacity: 1_000_000, refillPerSecond: 1_000_000 };

const twoRecordsRoute = defineRoute({
	name: "test.records",
	method: "POST",
	path: "/test/records",
	input: object({ outer: unknownRecord(), inner: unknownRecord() }),
	errors: ["invalid_input"] as const,
	caller: "anonymous",
	freshness: "not_required",
	originCheck: "checked",
	rateLimit: { perIpAddress: "none", perAccount: "none" },
	handler: async () => ({ accepted: true }),
});

function rawPost(path: string, text: string, origin: string): Request {
	return new Request(`https://api.example.com${path}`, {
		method: "POST",
		headers: { Origin: origin, "Content-Type": "application/json" },
		body: text,
	});
}

async function answerTo(text: string): Promise<number> {
	const { environment } = createHarness({ routes: [twoRecordsRoute] });
	const handler = toWebHandler({ http: environment }, { connectionAddress: () => "192.0.2.1" });
	const answer = await handler(rawPost("/test/records", text, ALLOWED_ORIGIN));
	return answer.status;
}

describe("a JSON body", () => {
	it.each([
		["at the top", '{"outer":{},"inner":{},"outer":{}}'],
		["one level down", '{"outer":{"a":1,"a":2},"inner":{}}'],
		["inside an array", '{"outer":{"list":[{"a":1},{"b":1,"b":2}]},"inner":{}}'],
		["spelt with an escape", '{"outer":{"a":1,"\\u0061":2},"inner":{}}'],
	])("naming one field twice %s is refused", async (_case, text) => {
		expect(await answerTo(text)).toBe(400);
	});

	it.each([
		["in two sibling objects", '{"outer":{"a":1},"inner":{"a":2}}'],
		["in two array items", '{"outer":{"list":[{"a":1},{"a":2}]},"inner":{}}'],
		["inside a string value", '{"outer":{"a":"{\\"a\\":1,\\"a\\":2}"},"inner":{}}'],
	])("naming one field once per object %s is accepted", async (_case, text) => {
		expect(await answerTo(text)).toBe(200);
	});
});

describe("a reset request naming its address twice", () => {
	let mounted: MountedAuth;

	beforeAll(async () => {
		mounted = await mountAuth("dupkeys", {
			rateLimit: { perIpAddress: UNLIMITED, perAccount: UNLIMITED },
		});
	});

	afterAll(async () => {
		await dropSchema(mounted.connection, mounted.schema);
		await mounted.connection.close();
	});

	it("is refused with invalid_input and mails neither address", async () => {
		mounted.email.clear();
		const answer = await mounted.handler(
			rawPost(
				"/password/request-reset",
				'{"email":"first@example.com","email":"second@example.com"}',
				TEST_ORIGIN,
			),
		);
		expect(answer.status).toBe(400);
		expect(await answer.json()).toMatchObject({ error: { code: "invalid_input" } });
		expect(mounted.email.recipients()).toEqual([]);
	});
});
