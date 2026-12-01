import { describe, expect, it } from "vitest";
import { object } from "../src/core/http/validators.js";
import type { PluginRoute, VelvePlugin } from "../src/core/plugin/config.js";
import { createVelveAuth } from "../src/index.js";
import { configFor } from "./auth-fixtures.js";
import { unreachableDriver } from "./plugin-fixtures.js";

/**
 * A plugin route's `name` begins with `${Id}.` and its path with `/x/${Id}/` (S-OWNER-11). The type
 * says so, and a plugin written in JavaScript is held to it at start, so no route is mounted under
 * another plugin's prefix, outside `/x/` or at the root of the instance.
 */

function routeOf(name: string, path: string): PluginRoute<"probe"> {
	return {
		name,
		method: "POST",
		path,
		input: object({}),
		errors: [] as const,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: { perIpAddress: { capacity: 10, refillPerSecond: 1 }, perAccount: "none" },
		handler: () => Promise.resolve({ ok: true }),
	} as PluginRoute<"probe">;
}

const STARTED = "started";

function startCodeOf(route: PluginRoute<"probe">): string | undefined {
	try {
		createVelveAuth(
			configFor({
				database: unreachableDriver(),
				plugins: [{ id: "probe", routes: [route] } as VelvePlugin<"probe">],
			}),
		);
		return STARTED;
	} catch (cause) {
		return (cause as { code?: string }).code;
	}
}

describe("a plugin route stays inside its own namespace at run time (S-OWNER-11)", () => {
	it("refuses a route whose path lies outside /x/<id>/", () => {
		expect(startCodeOf(routeOf("probe.reset", "/password/reset-now"))).toBe(
			"plugin_route_outside_its_namespace",
		);
	});

	it("refuses a route whose name does not begin with the plugin id", () => {
		expect(startCodeOf(routeOf("other.thing", "/x/probe/thing"))).toBe(
			"plugin_route_outside_its_namespace",
		);
	});

	it("refuses a segment a promise or every object reads inside the plugin's own namespace", () => {
		for (const segment of ["then", "catch", "finally", "toString", "valueOf", "constructor"]) {
			expect(startCodeOf(routeOf(`probe.${segment}`, `/x/probe/${segment}`)), segment).toBe(
				"route_name_segment_reserved",
			);
		}
	});

	it("starts a route inside its own namespace", () => {
		expect(startCodeOf(routeOf("probe.ping", "/x/probe/ping"))).toBe(STARTED);
	});
});
