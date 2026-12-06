import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { confirmAddressOf, type MountedAuth, mountAuth } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { normalisedAnswer, postTo } from "./flows-fixtures.js";

/**
 * 2.x stored an address through a normaliser that let `( ) < > [ ] : ; \ , "` through, so an
 * account whose address holds one, such as `first(work)@example.com`, is a real account after the
 * upgrade. Its owner still signs in by that address and can move to a new one. Nothing is ever
 * mailed to it, since a mailer reads those characters as address-list syntax; where a mail would
 * go there, the request answers as for any other such text, a signed-in change still goes through
 * with the skipped notice logged by name, and a confirmation resend answers a declared code with
 * its link spent. The upgrade notes give the SQL that finds these accounts.
 */

const PASSWORD = "correct-horse-battery-staple";
const LEGACY = "first(work)@example.com";
const LIST_SYNTAX = '()<>[]:;\\,"';
const PLAIN = ["plain.name+tag@example.com", "é@example.com"];
const GENEROUS = { capacity: 100_000, refillPerSecond: 100_000 };

let mounted: MountedAuth;
let userId = "";
let sessionCookie = "";

function sessionCookieIn(answer: Response): string {
	for (const header of answer.headers.getSetCookie()) {
		const pair = header.split(";")[0] ?? "";
		if (pair.startsWith(`${DEFAULT_COOKIE_NAMES.session}=`)) {
			return pair;
		}
	}
	return "";
}

async function signUp(email: string): Promise<{ id: string; cookie: string }> {
	const answer = await mounted.handler(postTo("/sign-up", { email, password: PASSWORD }));
	expect(answer.status).toBe(200);
	const { user } = (await answer.json()) as { user: { id: string } };
	return { id: user.id, cookie: sessionCookieIn(answer) };
}

//setup only: writes the address a 2.x sign-up stored, which 2.x's normaliser accepted unchanged
async function storeAsTwoPointXDid(id: string, address: string): Promise<void> {
	await mounted.connection.query(`UPDATE ${mounted.schema}.user SET email = $2 WHERE id = $1`, [
		id,
		address,
	]);
	await mounted.reseal(id);
}

async function linksOf(id: string, purpose: string): Promise<number> {
	const [row] = await mounted.connection.query<{ count: string }>(
		`SELECT count(*) AS count FROM ${mounted.schema}.one_time_token WHERE user_id = $1 AND purpose = $2`,
		[id, purpose],
	);
	return Number(row?.count ?? 0);
}

beforeAll(async () => {
	mounted = await mountAuth("legacyaddr", {
		rateLimit: { perIpAddress: GENEROUS, perAccount: GENEROUS },
	});
	const holder = await signUp("legacy-holder@example.com");
	userId = holder.id;
	sessionCookie = holder.cookie;
	await confirmAddressOf(mounted, "legacy-holder@example.com");
	await storeAsTwoPointXDid(userId, LEGACY);
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

describe("an account a 2.x sign-up stored with a parenthesis in its address", () => {
	it("still signs in by that address and its password", async () => {
		const answer = await mounted.handler(
			postTo("/sign-in/password", { email: LEGACY, password: PASSWORD }),
		);
		expect(answer.status).toBe(200);
	});

	it("is found by the SQL the upgrade notes give", async () => {
		const usage = readFileSync(new URL("../docs/guide/02-usage.md", import.meta.url), "utf8");
		const query = /```sql\n(SELECT id, email FROM velve\.user[^`]*)```/.exec(usage)?.[1];
		expect(query).toBeDefined();
		const rows = await mounted.connection.query<{ id: string }>(
			(query ?? "").replaceAll("velve.", `${mounted.schema}.`),
			[],
		);
		expect(rows.map((row) => row.id)).toEqual([userId]);
		const pattern = /email ~ '([^']*)'/.exec(query ?? "")?.[1] ?? "";
		const matched = await mounted.connection.query<{ address: string }>(
			`SELECT address FROM unnest(string_to_array($1, E'\n')) AS address WHERE address ~ $2`,
			[
				[...LIST_SYNTAX]
					.map((character) => `a${character}b@example.com`)
					.concat(PLAIN)
					.join("\n"),
				pattern,
			],
		);
		expect(matched.map((row) => row.address).sort()).toEqual(
			[...LIST_SYNTAX].map((character) => `a${character}b@example.com`).sort(),
		);
	});

	it("asks for a reset to that address and is answered as any other such text, mailing nothing", async () => {
		mounted.email.clear();
		const legacy = await mounted.handler(postTo("/password/request-reset", { email: LEGACY }));
		const nobody = await mounted.handler(
			postTo("/password/request-reset", { email: "nobody(else)@example.com" }),
		);
		expect(legacy.status).toBeLessThan(500);
		expect(await normalisedAnswer(legacy)).toBe(await normalisedAnswer(nobody));
		expect(mounted.email.kinds()).toEqual([]);
	});

	it("moves to a new address, and the notice it cannot get is logged by name, without a 500", async () => {
		mounted.email.clear();
		const requested = await mounted.handler(
			postTo("/email/request-change", { newEmail: "moved@example.com" }, { Cookie: sessionCookie }),
		);
		expect(requested.status).toBe(204);
		const link = mounted.email.messages.find((message) => message.kind === "email_change");
		const token = link !== undefined && "token" in link ? link.token : "";
		const before = mounted.log.lines.length;

		const redeemed = await mounted.handler(
			postTo("/email/redeem-change", { token }, { Cookie: sessionCookie }),
		);

		expect(redeemed.status).toBe(200);
		expect(mounted.email.kinds()).not.toContain("email_change_notice");
		expect(JSON.stringify(mounted.log.lines.slice(before))).toContain(
			'"errorClass":"UnmailableRecipient"',
		);
		const [row] = await mounted.connection.query<{ email: string }>(
			`SELECT email FROM ${mounted.schema}.user WHERE id = $1`,
			[userId],
		);
		expect(row?.email).toBe("moved@example.com");
	});

	it("asks for its confirmation mail again and gets address_not_mailable with the link spent", async () => {
		const unconfirmed = await signUp("unconfirmed-holder@example.com");
		await storeAsTwoPointXDid(unconfirmed.id, "second(home)@example.com");
		mounted.email.clear();

		const resent = await mounted.handler(
			postTo("/email/request-verification", {}, { Cookie: unconfirmed.cookie }),
		);

		expect(resent.status).toBe(409);
		expect(await resent.json()).toMatchObject({ error: { code: "address_not_mailable" } });
		expect(mounted.email.kinds()).toEqual([]);
		//the resend's link replaced the sign-up's and was spent when it could not be sent
		expect(await linksOf(unconfirmed.id, "email_verify")).toBe(0);
	});
});
