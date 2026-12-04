import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AnyRoute } from "../src/core/http/route.js";
import { requestTo, TEST_ORIGIN } from "./auth-fixtures.js";
import { mountWidest, signUpOn, type WidestMount } from "./widest-mount-fixtures.js";

/**
 * Every string field of every route is caller text. A NUL byte, a lone surrogate or a long value
 * in any of them is a caller error and is answered below 500: a 500 would mean the value reached
 * PostgreSQL unchecked, and an anonymous caller could fill the operator's log with internal errors.
 */

const HOSTILE = [
	["a NUL byte", "a\u0000b"],
	["a lone surrogate", "a\ud800b"],
	["8 KiB", "x".repeat(8 * 1024)],
] as const;

let mounted: WidestMount;
let sessionCookie = "";

beforeAll(async () => {
	mounted = await mountWidest("hostilestrings");
	sessionCookie = (await signUpOn(mounted)).sessionCookie;
});

afterAll(async () => {
	await mounted.close();
});

function inputFieldsOf(route: AnyRoute): readonly string[] {
	return (route as unknown as { readonly input: { readonly fields: readonly string[] } }).input
		.fields;
}

function requestFor(route: AnyRoute, value: string): Request {
	const path = route.path.replaceAll(/:([A-Za-z]+)/g, "github");
	const fields = Object.fromEntries(
		inputFieldsOf(route)
			.filter((field) => !route.path.includes(`:${field}`))
			.map((field) => [field, value]),
	);
	if (route.method === "GET") {
		const query = new URLSearchParams(fields).toString();
		return new Request(`https://api.example.com${path}${query === "" ? "" : `?${query}`}`, {
			headers: { Origin: TEST_ORIGIN, Cookie: sessionCookie },
		});
	}
	return requestTo(path, { body: fields, cookie: sessionCookie });
}

describe("a hostile string in any route field", () => {
	it("reaches the session routes through a signed-up caller", () => {
		expect(sessionCookie).toMatch(/^__Host-velve_session=/);
	});

	for (const [name, value] of HOSTILE) {
		it(`with ${name} is answered below 500 on every route`, async () => {
			const internal: string[] = [];
			for (const route of mounted.auth.routes) {
				if (route.caller === "server_only" || inputFieldsOf(route).length === 0) {
					continue;
				}
				const answer = await mounted.handler(requestFor(route, value));
				if (answer.status >= 500) {
					internal.push(`${route.method} ${route.path} answered ${answer.status}`);
				}
			}
			expect(internal).toEqual([]);
		});
	}
});
