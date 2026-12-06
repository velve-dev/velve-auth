import { VelveError } from "./error-map.js";

//no route input comes near this, so a larger body is refused while it is still arriving (E-3962)
const MAXIMUM_BODY_BYTES = 64 * 1024;

function declaresMoreThan(headers: Headers, maximumBytes: number): boolean {
	const declared = headers.get("content-length");
	return declared !== null && Number(declared) > maximumBytes;
}

async function stopReading(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<void> {
	try {
		await reader.cancel();
	} catch {
		return;
	}
}

/** cancels a body that will not be read, so its sender stops and nothing holds the stream (E-3983) */
export async function discardBody(message: {
	readonly body: ReadableStream<Uint8Array> | null;
}): Promise<void> {
	await cancelTheBody(message.body);
}

async function cancelTheBody(body: ReadableStream<Uint8Array> | null): Promise<void> {
	try {
		await body?.cancel();
	} catch {
		return;
	}
}

async function chunksWithin(
	body: ReadableStream<Uint8Array>,
	maximumBytes: number,
): Promise<Uint8Array[] | null> {
	const reader = body.getReader();
	const chunks: Uint8Array[] = [];
	let received = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) {
			return chunks;
		}
		received += value.byteLength;
		if (received > maximumBytes) {
			await stopReading(reader);
			return null;
		}
		chunks.push(value);
	}
}

function decodedText(chunks: readonly Uint8Array[]): string {
	const decoder = new TextDecoder();
	const parts = chunks.map((chunk) => decoder.decode(chunk, { stream: true }));
	return parts.join("") + decoder.decode();
}

/** the body as text, or null once it declares or passes the limit, never buffered whole first and then cancelled */
export async function boundedBodyText(
	message: { readonly headers: Headers; readonly body: ReadableStream<Uint8Array> | null },
	maximumBytes: number,
): Promise<string | null> {
	if (declaresMoreThan(message.headers, maximumBytes)) {
		//a body refused by its declared length is cancelled so the sender stops and nothing holds the stream
		await cancelTheBody(message.body);
		return null;
	}
	if (message.body === null) {
		return "";
	}
	const chunks = await chunksWithin(message.body, maximumBytes);
	return chunks === null ? null : decodedText(chunks);
}

/** the body as text, refused with `request_too_large` once it passes the limit and never buffered whole first */
export async function readBodyText(request: Request): Promise<string> {
	const text = await boundedBodyText(request, MAXIMUM_BODY_BYTES);
	if (text === null) {
		throw new VelveError("request_too_large");
	}
	return text;
}
