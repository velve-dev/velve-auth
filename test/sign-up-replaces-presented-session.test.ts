import { createHash } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { type MountedAuth, mountAuth } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { postTo } from "./flows-fixtures.js";

/**
 * Every way that writes a new session cookie removes the row of the session the browser
 * presented, whoever owns it, because the answer overwrites that cookie and a row left standing
 * is a live session nobody holds any more. The sign-up writes that cookie too.
 */

const PASSWORD = "correct-horse-battery-staple";

let mounted: MountedAuth;

beforeAll(async () => {
	mounted = await mountAuth("signuppresented", {
		rateLimit: {
			perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
			perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
		},
	});
}, 120_000);

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

function sessionCookieOf(answer: Response): string | null {
	for (const header of answer.headers.getSetCookie()) {
		const pair = header.split(";")[0] ?? "";
		const separator = pair.indexOf("=");
		if (pair.slice(0, separator) === DEFAULT_COOKIE_NAMES.session) {
			const value = pair.slice(separator + 1);
			return value === "" ? null : value;
		}
	}
	return null;
}

async function rowsHashedFrom(token: string): Promise<number> {
	const [row] = await mounted.connection.query<{ count: number }>(
		`SELECT count(*)::int AS count FROM ${mounted.schema}.session WHERE token_sha256 = $1`,
		[createHash("sha256").update(token, "utf8").digest()],
	);
	return row?.count ?? -1;
}

describe("a sign-up replaces the session the browser presented", () => {
	it("leaves no row for the presented token of another account once it wrote its own cookie", async () => {
		const first = await mounted.handler(
			postTo("/sign-up", { email: "presented@example.com", password: PASSWORD }),
		);
		const presented = sessionCookieOf(first);
		if (presented === null) {
			throw new Error("the first sign-up wrote no session cookie");
		}
		expect(await rowsHashedFrom(presented)).toBe(1);

		const second = await mounted.handler(
			postTo(
				"/sign-up",
				{ email: "second@example.com", password: PASSWORD },
				{ Cookie: `${DEFAULT_COOKIE_NAMES.session}=${presented}` },
			),
		);
		expect(second.status).toBe(200);
		const written = sessionCookieOf(second);
		expect(written).not.toBeNull();
		expect(written).not.toBe(presented);

		expect(await rowsHashedFrom(presented)).toBe(0);
	});

	it("removes the presented row alike when the address is already taken", async () => {
		const first = await mounted.handler(
			postTo("/sign-up", { email: "taken-presenter@example.com", password: PASSWORD }),
		);
		const presented = sessionCookieOf(first);
		if (presented === null) {
			throw new Error("the first sign-up wrote no session cookie");
		}

		const again = await mounted.handler(
			postTo(
				"/sign-up",
				{ email: "presented@example.com", password: PASSWORD },
				{ Cookie: `${DEFAULT_COOKIE_NAMES.session}=${presented}` },
			),
		);

		expect(again.status).toBe(200);
		expect(await rowsHashedFrom(presented)).toBe(0);
	});
});
