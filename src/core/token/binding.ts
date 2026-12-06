import { macUnderCurrentKey, verifyMacUnderKeyVersion } from "../keys/mac.js";
import type { KeyProvider } from "../keys/provider.js";
import type { OneTimeTokenPayload, OneTimeTokenPurpose } from "./purpose.js";

/** the kind of row a token hash stands in, which a hash moved to another table or purpose no longer matches */
export type TokenBindingPurpose =
	| "session"
	| "pending_authentication"
	| "webauthn_challenge"
	| OneTimeTokenPurpose;

/** the security-relevant content of a token row, in the form it is stored in */
export type TokenRowContent =
	| {
			readonly sessionId: string;
			readonly factors: readonly string[];
			readonly sessionEpoch: number;
			/** `created_at` in whole microseconds since the Unix epoch */
			readonly createdAtMicros: number;
			/** the account's session generation, which a session revoked on its own moves */
			readonly sessionGeneration: number;
			/** `idle_expires_at` in whole microseconds since the Unix epoch, as decimal digits */
			readonly idleExpiresAtMicros: string;
			/** `absolute_expires_at` in whole microseconds since the Unix epoch, as decimal digits */
			readonly absoluteExpiresAtMicros: string;
	  }
	| {
			readonly factors: readonly string[];
			readonly attempts: number;
			/** the account's session epoch the check that created the row read */
			readonly sessionEpoch: number;
			/** the account's attempt generation the row's last booking moved it to */
			readonly attemptGeneration: number;
			/** the sealed new password a mailed reset holds back for its second factor, null on every other row */
			readonly newPassword?: SealedNewPasswordDigest | null;
	  }
	| {
			readonly ceremony: string;
			/** the pending token hash a second-factor challenge is bound to, null on every other challenge */
			readonly pendingSha256?: Uint8Array | null;
	  }
	| { readonly payload: OneTimeTokenPayload | null };

/** what a pending row's MAC binds of the new password it holds, the ciphertext's SHA-256 and its key version */
interface SealedNewPasswordDigest {
	readonly ciphertextSha256: Uint8Array;
	readonly keyVersion: number;
}

/** everything a token MAC is taken over */
export interface TokenBinding {
	readonly purpose: TokenBindingPurpose;
	readonly ownerId: string | null;
	readonly tokenSha256: Uint8Array;
	readonly content: TokenRowContent;
}

/** the MAC stored beside a token hash and the token-mac version it was taken under */
export interface StoredTokenMac {
	readonly tokenMac: Uint8Array;
	readonly tokenMacKeyVersion: number;
}

/** the place a refused token row was presented at */
export type TokenBindingOccasion =
	| "sign_in"
	| "session_resolve"
	| "session_list"
	| "factor_check"
	| "token_redemption"
	| "change"
	| "maintenance";

/** what a refused token row tells the security-state alarm, and never the token or a hash */
export interface TokenBindingRefusal {
	/** null for a row that names no account, such as the cover artefact of an unknown address */
	readonly userId: string | null;
	readonly occasion: TokenBindingOccasion;
	/** seal_mismatch where the row was the library's but the account's state around it was not */
	readonly reason: "token_binding_mismatch" | "seal_mismatch";
	readonly verdict: "mismatch" | "key_version_unknown" | "key_unusable";
}

/** receives every refused token row, and whatever it throws does not change the refusal */
export type TokenBindingRefusalReport = (refusal: TokenBindingRefusal) => void;

const TOKEN_MAC_PURPOSE = "token-mac";

const BINDING_CONTEXT = "velve-auth/token-binding/v1";

const ABSENT = 0x00;
const TEXT = 0x01;
const BYTES = 0x02;
const LIST = 0x03;
const INTEGER = 0x04;

const LENGTH_BYTES = 4;

function field(type: number, length: number, body: Uint8Array): Uint8Array {
	const encoded = new Uint8Array(1 + LENGTH_BYTES + body.length);
	encoded[0] = type;
	new DataView(encoded.buffer).setUint32(1, length, false);
	encoded.set(body, 1 + LENGTH_BYTES);
	return encoded;
}

function textField(value: string): Uint8Array {
	const body = new TextEncoder().encode(value);
	return field(TEXT, body.length, body);
}

function bytesField(value: Uint8Array): Uint8Array {
	return field(BYTES, value.length, value);
}

const ABSENT_FIELD = field(ABSENT, 0, new Uint8Array(0));

const INTEGER_BYTES = 8;

//a value past the exact javascript integers would encode a number nobody stored
function integerField(value: number): Uint8Array {
	if (!Number.isSafeInteger(value)) {
		throw new RangeError("a bound integer must be an exact integer");
	}
	const body = new Uint8Array(INTEGER_BYTES);
	new DataView(body.buffer).setBigInt64(0, BigInt(value), false);
	return field(INTEGER, INTEGER_BYTES, body);
}

function optionalTextField(value: string | null): Uint8Array {
	return value === null ? ABSENT_FIELD : textField(value);
}

function concatenated(parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
	const total = parts.reduce((length, part) => length + part.length, 0);
	const joined = new Uint8Array(total);
	let offset = 0;
	for (const part of parts) {
		joined.set(part, offset);
		offset += part.length;
	}
	return joined;
}

//a reordered or repeated factor must not verify (S-INTEG-9)
function listField(items: readonly string[]): Uint8Array {
	return concatenated([field(LIST, items.length, new Uint8Array(0)), ...items.map(textField)]);
}

function canonicalJsonOf(value: unknown): string {
	if (Array.isArray(value)) {
		return `[${value.map(canonicalJsonOf).join(",")}]`;
	}
	if (typeof value === "object" && value !== null) {
		const entries = Object.entries(value).sort(([left], [right]) =>
			left < right ? -1 : left > right ? 1 : 0,
		);
		return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalJsonOf(entry)}`).join(",")}}`;
	}
	return JSON.stringify(value);
}

/** a one-time token's payload as stored, or null where the column holds a value no issue writes */
export type StoredPayload = { readonly payload: OneTimeTokenPayload | null } | null;

function isContainerOrNull(value: unknown): value is OneTimeTokenPayload | null {
	return typeof value === "object";
}

function parsedJsonOf(text: string): unknown {
	try {
		return JSON.parse(text);
	} catch {
		return undefined;
	}
}

//the payload is read as its jsonb text and parsed once so every driver gives one row one verdict (S-INTEG-9)
export function storedPayloadOf(text: string | null | undefined): StoredPayload {
	const decoded = text === null || text === undefined ? null : parsedJsonOf(text);
	return isContainerOrNull(decoded) ? { payload: decoded } : null;
}

//the payload must be taken in the form jsonb returns it in
export function canonicalPayloadOf(payload: OneTimeTokenPayload | null): string | null {
	return payload === null ? null : canonicalJsonOf(JSON.parse(JSON.stringify(payload)));
}

const UUID_DIGITS = /^[0-9a-f]{32}$/;

//every spelling postgresql reads as one uuid must bind as the one it hands back
function canonicalUuidOf(uuid: string): string {
	const lower = uuid.toLowerCase();
	const digits = lower.replace(/^\{(.*)\}$/, "$1").replaceAll("-", "");
	if (!UUID_DIGITS.test(digits)) {
		return lower;
	}
	return [
		digits.slice(0, 8),
		digits.slice(8, 12),
		digits.slice(12, 16),
		digits.slice(16, 20),
		digits.slice(20),
	].join("-");
}

//the purpose field must tell a session epoch from an attempt count (S-INTEG-9)
function contentField(content: TokenRowContent): Uint8Array {
	//a challenge bound to no pending sign-in encodes as it did before the binding existed (E-3994)
	if ("ceremony" in content) {
		return concatenated([
			textField(content.ceremony),
			...(content.pendingSha256 === undefined || content.pendingSha256 === null
				? []
				: [bytesField(content.pendingSha256)]),
		]);
	}
	if (!("factors" in content)) {
		return optionalTextField(canonicalPayloadOf(content.payload));
	}
	if ("sessionId" in content) {
		return concatenated([
			textField(canonicalUuidOf(content.sessionId)),
			listField(content.factors),
			integerField(content.sessionEpoch),
			integerField(content.createdAtMicros),
			integerField(content.sessionGeneration),
			textField(content.idleExpiresAtMicros),
			textField(content.absoluteExpiresAtMicros),
		]);
	}
	//a pending row without a new password encodes as it did before the reset held one back (E-3634)
	return concatenated([
		listField(content.factors),
		integerField(content.attempts),
		integerField(content.sessionEpoch),
		integerField(content.attemptGeneration),
		...(content.newPassword === undefined || content.newPassword === null
			? []
			: [
					bytesField(content.newPassword.ciphertextSha256),
					integerField(content.newPassword.keyVersion),
				]),
	]);
}

//two different rows must never encode alike (S-INTEG-9)
export function encodeTokenBinding(binding: TokenBinding): Uint8Array<ArrayBuffer> {
	return concatenated([
		textField(BINDING_CONTEXT),
		textField(binding.purpose),
		optionalTextField(binding.ownerId === null ? null : canonicalUuidOf(binding.ownerId)),
		bytesField(binding.tokenSha256),
		contentField(binding.content),
	]);
}

export async function bindToken(keys: KeyProvider, binding: TokenBinding): Promise<StoredTokenMac> {
	const { keyVersion, mac } = await macUnderCurrentKey(
		keys,
		TOKEN_MAC_PURPOSE,
		encodeTokenBinding(binding),
	);
	return { tokenMac: mac, tokenMacKeyVersion: keyVersion };
}

/** whether a stored token row was written by the library, checked before anything in it is used */
export type TokenBindingVerdict = "valid" | TokenBindingRefusal["verdict"];

export function checkTokenBinding(
	keys: KeyProvider,
	binding: TokenBinding,
	stored: StoredTokenMac,
): Promise<TokenBindingVerdict> {
	return verifyMacUnderKeyVersion(
		keys,
		TOKEN_MAC_PURPOSE,
		{ keyVersion: stored.tokenMacKeyVersion, mac: new Uint8Array(stored.tokenMac) },
		encodeTokenBinding(binding),
	);
}

//a row under an older version must be rebound on use before that version leaves the ring (S-KEY-5)
export async function reboundTokenMacIfStale(
	keys: KeyProvider,
	binding: TokenBinding,
	stored: StoredTokenMac,
): Promise<StoredTokenMac | null> {
	const { version } = await keys.current(TOKEN_MAC_PURPOSE);
	return version === stored.tokenMacKeyVersion ? null : bindToken(keys, binding);
}

//a column the mac leaves unbound may hold a value nothing here can carry and that row is then unusable (S-INTEG-9)
export function decodedOrNull<T>(decode: () => T): T | null {
	try {
		return decode();
	} catch (failure) {
		if (failure instanceof TypeError) {
			return null;
		}
		throw failure;
	}
}

//an alarm that throws must not turn a refusal into a different answer (S-INTEG-5)
function reportSwallowingFailure(
	report: TokenBindingRefusalReport | undefined,
	refusal: TokenBindingRefusal,
): void {
	try {
		report?.(refusal);
	} catch {
		return;
	}
}

export function reportRefusedTokenRow(
	report: TokenBindingRefusalReport | undefined,
	refusal: Omit<TokenBindingRefusal, "reason">,
): void {
	reportSwallowingFailure(report, { ...refusal, reason: "token_binding_mismatch" });
}

export function reportBrokenState(
	report: TokenBindingRefusalReport | undefined,
	refusal: Omit<TokenBindingRefusal, "verdict">,
): void {
	reportSwallowingFailure(report, { ...refusal, verdict: "mismatch" });
}
