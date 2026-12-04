import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type MountedAuth, mountAuth, requestTo } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";

/**
 * Every answer the handler writes carries `X-Content-Type-Options: nosniff` (OWASP ASVS V3.4.4), so
 * a browser never reads a JSON answer that holds caller text, such as a passkey label, as markup.
 */

let mounted: MountedAuth;

beforeAll(async () => {
	mounted = await mountAuth("nosniff");
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

describe("the answer", () => {
	it.each([
		["a reading route", () => requestTo("/session", { method: "GET" })],
		["a route without a body", () => requestTo("/sign-out")],
		["a refused origin", () => requestTo("/sign-out", { origin: "https://evil.example.net" })],
		["refused input", () => requestTo("/password/request-reset", { body: { email: 7 } })],
		["an unknown path", () => requestTo("/no-such-route", { method: "GET" })],
	])("to %s forbids content sniffing", async (_case, request) => {
		const answer = await mounted.handler(request());
		expect(answer.headers.get("X-Content-Type-Options")).toBe("nosniff");
	});
});
