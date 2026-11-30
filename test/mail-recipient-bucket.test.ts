import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { toWebHandler } from "../src/core/http/web-handler.js";
import { createTestClock } from "../src/testing/index.js";
import { type MountedAuth, mountAuth } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { normalisedAnswer, postTo } from "./flows-fixtures.js";

const KNOWN = "inbox@example.com";
const UNKNOWN = "nobody@example.com";
const MAILS_PER_RECIPIENT = 5;
const REQUESTS = 12;
const MAILING_ROUTES = ["/password/request-reset", "/sign-in/magic-link/request"] as const;

const clock = createTestClock();
let mounted: MountedAuth;
let handler: (request: Request) => Promise<Response>;

beforeAll(async () => {
	mounted = await mountAuth("mailbucket", { clock });
	handler = toWebHandler(mounted.auth, {
		connectionAddress: (request) => request.headers.get("x-test-client"),
	});
	const created = await handler(
		postTo(
			"/sign-up",
			{ email: KNOWN, password: "correct-horse-battery-staple" },
			{ "x-test-client": "203.0.113.5" },
		),
	);
	expect(created.status).toBe(200);
	clock.advanceBy(24 * 3600 * 1000);
	mounted.email.clear();
}, 60_000);

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

async function requestMailsFor(email: string): Promise<string[]> {
	const answers: string[] = [];
	for (let request = 0; request < REQUESTS; request += 1) {
		const path = MAILING_ROUTES[request % MAILING_ROUTES.length] ?? "";
		const answer = await handler(
			postTo(path, { email }, { "x-test-client": `${20 + request}.0.0.1` }),
		);
		answers.push(`${answer.status}\n${await normalisedAnswer(answer)}`);
	}
	return answers;
}

function mailsTo(email: string): number {
	return mounted.email.recipients().filter((recipient) => recipient === email).length;
}

describe("one inbox gets a bounded number of mails however many networks name it", () => {
	it("mails a known and an unknown address alike, and answers every request the same", async () => {
		const known = await requestMailsFor(KNOWN);
		const unknown = await requestMailsFor(UNKNOWN);

		expect(mailsTo(KNOWN)).toBe(MAILS_PER_RECIPIENT);
		expect(mailsTo(UNKNOWN)).toBe(MAILS_PER_RECIPIENT);
		expect(new Set([...known, ...unknown]).size).toBe(1);
		expect(known[0]?.startsWith("204")).toBe(true);
	});

	it("mails again once the recipient's bucket has refilled", async () => {
		clock.advanceBy(300 * 1000);

		await handler(
			postTo("/password/request-reset", { email: KNOWN }, { "x-test-client": "100.64.1.1" }),
		);

		expect(mailsTo(KNOWN)).toBe(MAILS_PER_RECIPIENT + 1);
	});
});
