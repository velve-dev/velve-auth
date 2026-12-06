import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { EmailMessage } from "../src/core/auth/config.js";
import { sendOrUndo } from "../src/core/flows/artefact.js";
import { normaliseEmail } from "../src/core/identity/normalise.js";
import { testKeyProvider } from "./auth-fixtures.js";
import { jsonPost, mountWidest, type WidestMount } from "./widest-mount-fixtures.js";

/**
 * A request that mails an address the caller names hands the send callback that address as `to`.
 * A mailer reads a line break there as a new header and a comma as a second recipient, so only
 * one address the library normalised may ever reach it, whether or not an account owns it.
 */

const MAILED_REQUESTS = [
	"/password/request-reset",
	"/sign-in/magic-link/request",
	"/passkey-recovery/request",
] as const;

const NOT_ONE_ADDRESS = [
	"nobody@example.com\r\nBcc: everyone@example.net",
	"first@example.net, second@example.net, third@example.net",
	"first,second@example.net",
	"<first@example.net>",
	'"first second"@example.net',
] as const;

const sent: EmailMessage[] = [];
let mount: WidestMount;

beforeAll(async () => {
	mount = await mountWidest("mailrecipient", {
		email: {
			send: (message) => {
				sent.push(message);
				return Promise.resolve();
			},
		},
	});
});

afterAll(async () => {
	await mount.close();
});

describe("a mailed request", () => {
	for (const path of MAILED_REQUESTS) {
		for (const text of NOT_ONE_ADDRESS) {
			it(`on ${path} refuses ${JSON.stringify(text)} and mails nobody`, async () => {
				sent.length = 0;
				const answer = await mount.handler(jsonPost(path, { email: text }));
				expect(answer.status).toBe(400);
				expect(await answer.json()).toMatchObject({ error: { code: "invalid_input" } });
				expect(sent).toEqual([]);
			});
		}

		it(`on ${path} mails an unknown address in its normalised form`, async () => {
			sent.length = 0;
			const answer = await mount.handler(jsonPost(path, { email: "  Nobody@Example.COM " }));
			expect(answer.status).toBe(204);
			expect(sent.map((message) => message.to)).toEqual(["nobody@example.com"]);
		});
	}
});

describe("the normalisation of an address", () => {
	it.each(NOT_ONE_ADDRESS)("refuses %j as more or less than one address", (text) => {
		expect(normaliseEmail(text).accepted).toBe(false);
	});
});

describe("the one place that hands a message to the send callback", () => {
	it.each([...NOT_ONE_ADDRESS, "Nobody@Example.com"])(
		"refuses the recipient %j and never calls send",
		async (to) => {
			const handed: EmailMessage[] = [];
			const mailer = {
				driver: mount.connection,
				schema: mount.schema,
				keys: testKeyProvider(),
				email: {
					send: (message: EmailMessage) => {
						handed.push(message);
						return Promise.resolve();
					},
				},
			};
			await expect(
				sendOrUndo(mailer, null, { kind: "email_change_notice", to, userId: "any" }),
			).rejects.toThrow();
			expect(handed).toEqual([]);
		},
	);
});
