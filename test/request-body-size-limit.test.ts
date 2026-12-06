import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type MountedAuth, mountAuth, TEST_ORIGIN } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";

/**
 * No route takes more than a few kilobytes, so the handler stops reading a body once it passes
 * 64 KiB and answers 413 `request_too_large`. It reads the body as a stream and counts as it goes,
 * so an anonymous caller cannot make one request hold megabytes in memory.
 */

const UNLIMITED = { capacity: 1_000_000, refillPerSecond: 1_000_000 };
const LIMIT_BYTES = 64 * 1024;
const CHUNK_BYTES = 16 * 1024;
const OFFERED_BYTES = 64 * 1024 * 1024;

let mounted: MountedAuth;

beforeAll(async () => {
	mounted = await mountAuth("bodylimit", {
		rateLimit: { perIpAddress: UNLIMITED, perAccount: UNLIMITED },
	});
});

afterAll(async () => {
	await dropSchema(mounted.connection, mounted.schema);
	await mounted.connection.close();
});

interface CountingBody {
	readonly stream: ReadableStream<Uint8Array>;
	delivered(): number;
}

function countingBody(totalBytes: number): CountingBody {
	const opening = new TextEncoder().encode('{"email":"a@example.com","password":"');
	const filler = new Uint8Array(CHUNK_BYTES).fill(0x61);
	let delivered = 0;
	const stream = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (delivered >= totalBytes) {
				controller.enqueue(new TextEncoder().encode('"}'));
				controller.close();
				return;
			}
			const chunk = delivered === 0 ? opening : filler;
			delivered += chunk.byteLength;
			controller.enqueue(chunk);
		},
	});
	return { stream, delivered: () => delivered };
}

function passwordSignIn(body: ReadableStream<Uint8Array>, headers: Record<string, string> = {}) {
	return new Request("https://api.example.com/sign-in/password", {
		method: "POST",
		headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json", ...headers },
		body,
		duplex: "half",
	} as RequestInit);
}

describe("a request body", () => {
	it("of 64 MiB is refused with 413 after the handler read little more than the limit", async () => {
		const body = countingBody(OFFERED_BYTES);
		const answer = await mounted.handler(passwordSignIn(body.stream));
		expect(answer.status).toBe(413);
		expect(await answer.json()).toMatchObject({ error: { code: "request_too_large" } });
		expect(body.delivered()).toBeLessThanOrEqual(LIMIT_BYTES + 2 * CHUNK_BYTES);
	}, 60_000);

	it("whose declared length passes the limit is refused before it is read", async () => {
		const body = countingBody(OFFERED_BYTES);
		const answer = await mounted.handler(
			passwordSignIn(body.stream, { "Content-Length": String(OFFERED_BYTES) }),
		);
		expect(answer.status).toBe(413);
		expect(body.delivered()).toBeLessThanOrEqual(2 * CHUNK_BYTES);
	});

	it("whose declared length passes the limit is cancelled rather than left open", async () => {
		let cancelled = false;
		const stream = new ReadableStream<Uint8Array>({
			pull(controller) {
				controller.enqueue(new Uint8Array(CHUNK_BYTES));
			},
			cancel() {
				cancelled = true;
			},
		});
		const answer = await mounted.handler(
			passwordSignIn(stream, { "Content-Length": String(OFFERED_BYTES) }),
		);
		expect(answer.status).toBe(413);
		expect(cancelled).toBe(true);
	});

	it("just under the limit is read and answered on its merits", async () => {
		const body = countingBody(LIMIT_BYTES - 2 * CHUNK_BYTES);
		const answer = await mounted.handler(passwordSignIn(body.stream));
		expect(answer.status).toBe(401);
		expect(await answer.json()).toMatchObject({ error: { code: "invalid_credentials" } });
	});
});
