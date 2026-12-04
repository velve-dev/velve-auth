import { VelveError } from "./error-map.js";

//no route input comes near this, so a larger body is refused while it is still arriving (E-3962)
const MAXIMUM_BODY_BYTES = 64 * 1024;

function declaresTooLargeABody(request: Request): boolean {
	const declared = request.headers.get("content-length");
	return declared !== null && Number(declared) > MAXIMUM_BODY_BYTES;
}

async function stopReading(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<void> {
	try {
		await reader.cancel();
	} catch {
		return;
	}
}

async function cancelTheBody(body: ReadableStream<Uint8Array> | null): Promise<void> {
	try {
		await body?.cancel();
	} catch {
		return;
	}
}

async function chunksWithinTheLimit(body: ReadableStream<Uint8Array>): Promise<Uint8Array[]> {
	const reader = body.getReader();
	const chunks: Uint8Array[] = [];
	let received = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) {
			return chunks;
		}
		received += value.byteLength;
		if (received > MAXIMUM_BODY_BYTES) {
			await stopReading(reader);
			throw new VelveError("request_too_large");
		}
		chunks.push(value);
	}
}

function decodedText(chunks: readonly Uint8Array[]): string {
	const decoder = new TextDecoder();
	const parts = chunks.map((chunk) => decoder.decode(chunk, { stream: true }));
	return parts.join("") + decoder.decode();
}

/** the body as text, refused with `request_too_large` once it passes the limit and never buffered whole first */
export async function readBodyText(request: Request): Promise<string> {
	if (declaresTooLargeABody(request)) {
		//a body refused by its declared length is cancelled so the sender stops and nothing holds the stream
		await cancelTheBody(request.body);
		throw new VelveError("request_too_large");
	}
	if (request.body === null) {
		return "";
	}
	return decodedText(await chunksWithinTheLimit(request.body));
}
