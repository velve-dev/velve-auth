import { afterAll, beforeAll, describe, expect, expectTypeOf, it } from "vitest";
import type { VelveRouteTable } from "../src/client/routes.js";
import type { ClientMethodOf } from "../src/client/surface.js";
import { jsonPost, mountWidest, type WidestMount } from "./widest-mount-fixtures.js";

/**
 * Each route declares the codes it can return, and the client narrows `error.code` to them. The
 * handler itself answers three codes on any route, whatever the route's own logic: invalid_input
 * for a body, query or path it cannot read, request_too_large for a body past the limit, and
 * internal_error for a fault. Every route declares them, so a client that switches over a route's
 * codes is never told one of them cannot happen.
 */

const HANDLER_CODES = ["invalid_input", "request_too_large", "internal_error"] as const;

let mounted: WidestMount;

beforeAll(async () => {
	mounted = await mountWidest("handlercodes");
});

afterAll(async () => {
	await mounted.close();
});

describe("every route", () => {
	it.each(HANDLER_CODES)("declares %s among the codes it can return", (code) => {
		const undeclared = mounted.auth.routes
			.filter((route) => !(route.errors as readonly string[]).includes(code))
			.map((route) => route.name);
		expect(undeclared).toEqual([]);
	});

	it("answers request_too_large to an oversized body on a POST route", async () => {
		const answer = await mounted.handler(
			jsonPost("/sign-in/magic-link/request", { email: "a@example.com", pad: "x".repeat(70_000) }),
		);
		expect(answer.status).toBe(413);
		expect(await answer.json()).toMatchObject({ error: { code: "request_too_large" } });
	});

	it("answers invalid_input to a body it cannot read on a session route", async () => {
		const answer = await mounted.handler(
			new Request("https://api.example.com/session/revoke-others", {
				method: "POST",
				headers: { Origin: "https://app.example.com", "Content-Type": "application/json" },
				body: "{",
			}),
		);
		expect(answer.status).toBe(400);
		expect(await answer.json()).toMatchObject({ error: { code: "invalid_input" } });
	});
});

type SignOutCode = Extract<
	Awaited<ReturnType<ClientMethodOf<VelveRouteTable[0]>>>,
	{ ok: false }
>["error"]["code"];

describe("the client's narrowed code of a route", () => {
	it("includes every code the handler answers on any route", () => {
		expectTypeOf<Extract<SignOutCode, (typeof HANDLER_CODES)[number]>>().toEqualTypeOf<
			(typeof HANDLER_CODES)[number]
		>();
	});
});
