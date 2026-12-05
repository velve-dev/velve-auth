import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Driver } from "../src/core/db/driver.js";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { createVelveAuth } from "../src/index.js";
import { configFor, testKeyProvider } from "./auth-fixtures.js";
import { dropSchema, type MigratedSchema, openMigratedSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

//the length of a new password is judged on the input alone, before any account is resolved (S-DOS-2)

const KNOWN = "known@example.com";
const keys = testKeyProvider();
const statements: string[] = [];
let migrated: MigratedSchema;
let handler: (request: Request) => Promise<Response>;

function recording(inner: Driver): Driver {
	return {
		query: (sql, parameters) => {
			statements.push(sql.replace(/\s+/g, " ").trim());
			return inner.query(sql, parameters);
		},
		transaction: (run) => inner.transaction((transaction) => run(recording(transaction))),
	};
}

beforeAll(async () => {
	migrated = await openMigratedSchema("recovery_reset_length_first");
	handler = toWebHandler(
		createVelveAuth(
			configFor({
				database: recording(migrated.connection),
				schema: migrated.schema,
				keys,
				rateLimit: {
					perIpAddress: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
					perAccount: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
				},
			}),
		),
		{ connectionAddress: () => "192.0.2.1" },
	);
	const created = await handler(
		postTo("/sign-up", { email: KNOWN, password: "the owner's long enough password" }),
	);
	expect(created.status).toBe(200);
}, 60_000);

afterAll(async () => {
	await dropSchema(migrated.connection, migrated.schema);
	await migrated.connection.close();
});

describe("the recovery-code reset with an oversized new password (S-DOS-2)", () => {
	it("refuses the password before it resolves the account", async () => {
		statements.length = 0;
		await handler(
			postTo("/password/redeem-reset-with-recovery-code", {
				email: KNOWN,
				recoveryCode: "aaaaa-bbbbb",
				newPassword: "x".repeat(20_000),
			}),
		);
		const resolvedTheAccount = statements.some((sql) =>
			/FROM \S+\."?user"? WHERE email = \$1 OR username_key/.test(sql),
		);
		expect(resolvedTheAccount).toBe(false);
	});
});
