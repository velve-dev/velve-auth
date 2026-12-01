import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PluginRequestContext } from "../src/core/http/route.js";
import { object } from "../src/core/http/validators.js";
import type { PluginRoute, VelvePlugin } from "../src/core/plugin/config.js";
import { type MountedAuth, mountAuth, requestTo, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";

/**
 * A table named inside a string literal is data to the statement check, so a built-in that reads
 * the relation it is named in text must be refused by its name (S-OWNER-10, E-2454).
 */

let statement: (schema: string) => string = () => "SELECT 1";
const answers: unknown[] = [];

const READER: VelvePlugin<"rdr"> = {
	id: "rdr",
	routes: [
		{
			name: "rdr.run",
			method: "POST",
			path: "/x/rdr/run",
			input: object({}),
			errors: [] as const,
			caller: "anonymous",
			freshness: "not_required",
			originCheck: "checked",
			rateLimit: { perIpAddress: { capacity: 1000, refillPerSecond: 10 }, perAccount: "none" },
			handler: async (_input: unknown, context: PluginRequestContext) => {
				try {
					answers.push(await context.plugin.ownTables.query(statement(context.plugin.schema), []));
				} catch (cause) {
					answers.push(cause);
				}
				return { ran: true };
			},
		} as PluginRoute<"rdr">,
	],
};

let mounted: MountedAuth;

beforeAll(async () => {
	mounted = await mountAuth("reviewtablebyname", { plugins: [READER] });
	await mounted.auth.signUp.withPassword({
		email: "held@example.com",
		password: "correct-horse-battery-staple",
		origin: TEST_ORIGIN,
		ipAddress: "192.0.2.1",
	});
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

async function run(sql: (schema: string) => string): Promise<unknown> {
	statement = sql;
	answers.length = 0;
	await mounted.handler(requestTo("/x/rdr/run", { body: {} }));
	return answers[0];
}

describe("ownTables.query reads no core table through a function in the default configuration", () => {
	it("refuses table_to_xml on the session table", async () => {
		const answer = await run(
			(schema) => `SELECT table_to_xml('${schema}.session', true, false, '')::text AS x`,
		);

		expect(answer, "the plugin read every session row").toBeInstanceOf(Error);
	});

	it("refuses schema_to_xml on the core schema", async () => {
		const answer = await run(
			(schema) => `SELECT schema_to_xml('${schema}', true, false, '')::text AS x`,
		);

		expect(answer, "the plugin read every core table").toBeInstanceOf(Error);
	});

	it("refuses database_to_xml and the xmlschema forms of the family", async () => {
		for (const call of [
			"database_to_xml(true, false, '')",
			"database_to_xml_and_xmlschema(true, false, '')",
			"pg_catalog.table_to_xml_and_xmlschema('rdr_none', true, false, '')",
			"\"schema_to_xmlschema\"('public', true, false, '')",
		]) {
			expect(await run(() => `SELECT ${call}::text AS x`), call).toBeInstanceOf(Error);
		}
	});

	it("still runs a statement on the plugin's own terms", async () => {
		expect(await run(() => "SELECT 1 AS one")).toStrictEqual([{ one: 1 }]);
	});
});
