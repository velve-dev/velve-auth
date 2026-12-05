import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Driver } from "../src/core/db/driver.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { createVelveAuth, type SecurityStateAnchor } from "../src/index.js";
import { configFor, confirmAddressUnder, testKeyProvider } from "./auth-fixtures.js";
import { dropSchema, type MigratedSchema, openMigratedSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

//a wrong code must cost the same statements and anchor calls whether the address has an account or not (S-TIM-6)

const KNOWN = "known@example.com";
const UNKNOWN = "unknown@example.com";
const PASSWORD = "the owner's long enough password";
const WRONG_CODE = "aaaaa-bbbbb";

const keys = testKeyProvider();
const statements: string[] = [];
let anchorCalls = 0;
let migrated: MigratedSchema;
let handler: (request: Request) => Promise<Response>;

function recording(inner: Driver): Driver {
	return {
		query: (sql, parameters) => {
			statements.push(sql.replace(/\s+/g, " ").trim().slice(0, 70));
			return inner.query(sql, parameters);
		},
		transaction: (run) => {
			statements.push("BEGIN");
			return inner.transaction((transaction) => run(recording(transaction)));
		},
	};
}

const anchor: SecurityStateAnchor = {
	recordSeal: () => Promise.resolve(),
	minimumVersion: () => {
		anchorCalls += 1;
		return Promise.resolve(null);
	},
};

beforeAll(async () => {
	migrated = await openMigratedSchema("recovery_code_unknown");
	handler = toWebHandler(
		createVelveAuth(
			configFor({
				database: recording(migrated.connection),
				schema: migrated.schema,
				keys,
				plugins: [{ id: "anchor", securityStateAnchor: anchor }],
				rateLimit: {
					perIpAddress: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
					perAccount: { capacity: 1_000_000, refillPerSecond: 1_000_000 },
				},
			}),
		),
		{ connectionAddress: () => "192.0.2.1" },
	);
	const signedUp = await handler(postTo("/sign-up", { email: KNOWN, password: PASSWORD }));
	expect(signedUp.status).toBe(200);
	await confirmAddressUnder(migrated, keys, KNOWN);
	const session = signedUp.headers
		.getSetCookie()
		.map((header) => header.split(";")[0] ?? "")
		.find((pair) => pair.startsWith(`${DEFAULT_COOKIE_NAMES.session}=`));
	const generated = await handler(
		postTo("/factor/recovery/generate", {}, { Cookie: session ?? "" }),
	);
	expect(generated.status).toBe(200);
}, 60_000);

afterAll(async () => {
	await dropSchema(migrated.connection, migrated.schema);
	await migrated.connection.close();
});

async function wrongCodeFor(email: string) {
	statements.length = 0;
	anchorCalls = 0;
	const answer = await handler(
		postTo("/password/redeem-reset-with-recovery-code", {
			email,
			recoveryCode: WRONG_CODE,
			newPassword: "correct-horse-battery-staple",
		}),
	);
	return {
		status: answer.status,
		body: await answer.text(),
		statements: [...statements],
		anchorCalls,
	};
}

describe("the reset with a recovery code and a wrong code", () => {
	it("answers alike, runs the same statements and asks the anchor alike for a known and an unknown address", async () => {
		const known = await wrongCodeFor(KNOWN);
		const unknown = await wrongCodeFor(UNKNOWN);

		expect(known.status).toBe(401);
		expect(unknown).toStrictEqual(known);
	});
});
