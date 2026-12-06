import { describe, expect, it } from "vitest";
import { fetchJsonFromProvider, type OutboundFetch } from "../src/core/oauth/outbound.js";

//a provider, or whoever answers in its place, must not make the server hold an answer of any size
const KIB = 1024;
const REQUEST = { url: "https://provider.example/token", headers: {} } as const;

function answering(response: () => Response): OutboundFetch {
	return () => Promise.resolve(response());
}

//an answer that never ends, which counts how much of it the server pulled
function endlessAnswer(): { response: Response; pulled: () => number; cancelled: () => boolean } {
	let pulled = 0;
	let cancelled = false;
	const chunk = new TextEncoder().encode(`{"padding":"${"x".repeat(16 * KIB)}`);
	const body = new ReadableStream<Uint8Array>({
		pull(controller) {
			pulled += chunk.byteLength;
			controller.enqueue(chunk);
		},
		cancel() {
			cancelled = true;
		},
	});
	return {
		response: new Response(body, { status: 200 }),
		pulled: () => pulled,
		cancelled: () => cancelled,
	};
}

function jsonOfSize(bytes: number): string {
	const frame = '{"padding":""}';
	return `{"padding":"${"x".repeat(bytes - frame.length)}"}`;
}

describe("the answer of an OAuth provider", () => {
	it("is refused as oauth_provider_error once it passes 256 KiB, and the rest is never read", async () => {
		const endless = endlessAnswer();

		const read = fetchJsonFromProvider(
			answering(() => endless.response),
			REQUEST,
		);

		await expect(read).rejects.toMatchObject({ code: "oauth_provider_error" });
		expect(endless.pulled()).toBeLessThanOrEqual(256 * KIB + 32 * KIB);
		expect(endless.cancelled()).toBe(true);
	});

	it("is refused when it declares more than 256 KiB", async () => {
		const read = fetchJsonFromProvider(
			answering(
				() =>
					new Response("{}", {
						status: 200,
						headers: { "content-length": String(256 * KIB + 1) },
					}),
			),
			REQUEST,
		);

		await expect(read).rejects.toMatchObject({ code: "oauth_provider_error" });
	});

	it.each([
		["an error status", 500],
		["a redirect", 302],
	])("is cancelled unread when it is %s", async (_case, status) => {
		const endless = endlessAnswer();
		const refused = new Response(endless.response.body, {
			status,
			headers: status === 302 ? { location: "https://elsewhere.example/" } : {},
		});

		const read = fetchJsonFromProvider(
			answering(() => refused),
			REQUEST,
		);

		await expect(read).rejects.toMatchObject({ code: "oauth_provider_error" });
		expect(endless.cancelled()).toBe(true);
	});

	it("is read whole at exactly 256 KiB", async () => {
		const read = fetchJsonFromProvider(
			answering(() => new Response(jsonOfSize(256 * KIB), { status: 200 })),
			REQUEST,
		);

		await expect(read).resolves.toHaveProperty("padding");
	});
});
