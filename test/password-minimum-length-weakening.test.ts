import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SECURITY_OPTIONS } from "../src/core/auth/security-options.js";
import { DEFAULT_MINIMUM_LENGTH, MINIMUM_LENGTH_FLOOR } from "../src/core/password/config.js";
import { createVelveAuth } from "../src/index.js";
import { configFor, createLogSink, type MountedAuth, mountAuth } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";

//a minimum below the default of 15 is a weakening the start reports (E-3985, S-DEFAULT-1)
const WEAKENED_LINE = "a security option is weaker than its default";
let mounted: MountedAuth;

beforeAll(async () => {
	mounted = await mountAuth("weakening_minimum_length", {});
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

function startedWith(minimumLength: number | undefined) {
	const log = createLogSink();
	const auth = createVelveAuth(
		configFor({
			database: mounted.connection,
			schema: mounted.schema,
			log: log.write,
			...(minimumLength === undefined ? {} : { password: { minimumLength } }),
		}),
	);
	const logged = log.lines
		.filter((line) => line.message === WEAKENED_LINE)
		.map((line) => line.fields.option);
	return { weakenings: auth.weakenings, logged };
}

describe("a password minimum below the default", () => {
	it.each([MINIMUM_LENGTH_FLOOR, DEFAULT_MINIMUM_LENGTH - 1])(
		"is reported at start and listed in auth.weakenings when set to %i",
		(minimumLength) => {
			const { weakenings, logged } = startedWith(minimumLength);

			expect(weakenings).toStrictEqual([
				{ option: "password", chosen: `minimumLength ${minimumLength}` },
			]);
			expect(logged).toStrictEqual(["password"]);
		},
	);

	it.each([undefined, DEFAULT_MINIMUM_LENGTH, DEFAULT_MINIMUM_LENGTH + 5])(
		"is not reported when the minimum is %s",
		(minimumLength) => {
			const { weakenings, logged } = startedWith(minimumLength);

			expect([weakenings, logged]).toStrictEqual([[], []]);
		},
	);

	it("is named in the password row as what weakens it, beside the default of 15", () => {
		const row = SECURITY_OPTIONS.find((option) => option.option === "password");

		expect(row?.weakenedBy).not.toMatch(/^nothing/);
		expect(row?.weakenedBy).toContain("minimumLength");
		expect(row?.safeDefault).toContain(`minimum length ${DEFAULT_MINIMUM_LENGTH}`);
	});
});
