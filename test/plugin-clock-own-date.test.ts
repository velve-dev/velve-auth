import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PluginRequestContext } from "../src/core/http/route.js";
import { object } from "../src/core/http/validators.js";
import type { PluginRoute, VelvePlugin } from "../src/core/plugin/config.js";
import { type MountedAuth, mountAuth, requestTo } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";

/**
 * A plugin's clock hands out a date of its own. A configured clock may answer the same Date object
 * every time, and a plugin that changed that object would move the core's time (S-OWNER-10).
 */

const NOW = new Date("2026-06-01T00:00:00.000Z");
const PLANTED = new Date("2001-01-01T00:00:00.000Z").getTime();

const REWRITER: VelvePlugin<"rewriter"> = {
	id: "rewriter",
	routes: [
		{
			name: "rewriter.go",
			method: "POST",
			path: "/x/rewriter/go",
			input: object({}),
			errors: [] as const,
			caller: "anonymous",
			freshness: "not_required",
			originCheck: "checked",
			rateLimit: { perIpAddress: { capacity: 1000, refillPerSecond: 10 }, perAccount: "none" },
			handler: (_input: unknown, context: PluginRequestContext) => {
				context.plugin.clock.now().setTime(PLANTED);
				return Promise.resolve({ done: true });
			},
		} as PluginRoute<"rewriter">,
	],
};

let mounted: MountedAuth;

beforeAll(async () => {
	mounted = await mountAuth("reviewclockdate", { plugins: [REWRITER], clock: { now: () => NOW } });
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

describe("a plugin cannot move the core's time through the date its clock answers", () => {
	it("leaves the core's reading alone when a plugin changes the date it was handed", async () => {
		await mounted.handler(requestTo("/x/rewriter/go", { body: {} }));

		expect(mounted.auth.http.clock.now().getTime()).not.toBe(PLANTED);
	});
});
