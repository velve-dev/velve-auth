import { encodeBase64Url } from "../keys/base64url.js";
import type { KeyProvider } from "../keys/provider.js";
import { type IpAddressPrefixLengths, ipAddressNetwork } from "../net/ip-address.js";

//rotating addresses inside an ipv6 /64 prefix must not buy an attacker a second bucket
const RATE_LIMIT_PREFIX_LENGTHS: IpAddressPrefixLengths = { ipv4: 32, ipv6: 64 };

//an attacker must not hold a second bucket on one account per subscriber, who is often handed a /48 or shares a /24 (S-RATE-12)
const ACCOUNT_NETWORK_PREFIX_LENGTHS: IpAddressPrefixLengths = { ipv4: 24, ipv6: 48 };

//an unresolved or rejected address must count on one shared bucket per route (E-384)
const ADDRESS_UNRESOLVED = "unresolved";

//the separator must not occur in an address network or a base64url digest
const FIELD_SEPARATOR = "|";

const utf8 = new TextEncoder();

function addressNetworkOf(ipAddress: string | null, prefixLengths: IpAddressPrefixLengths): string {
	const network = ipAddress === null ? null : ipAddressNetwork(ipAddress, prefixLengths);
	return network ?? ADDRESS_UNRESOLVED;
}

export function addressBucketKey(routeName: string, ipAddress: string | null): string {
	return ["ip", routeName, addressNetworkOf(ipAddress, RATE_LIMIT_PREFIX_LENGTHS)].join(
		FIELD_SEPARATOR,
	);
}

/** the token pepper an identifier digest is taken under */
export type Pepper = CryptoKey;

async function currentPepper(keys: KeyProvider): Promise<Pepper> {
	return (await keys.current("token-pepper")).key;
}

/** the current token pepper, and the one before it while the provider still holds it */
export async function peppersOf(
	keys: KeyProvider,
): Promise<{ readonly current: Pepper; readonly previous: Pepper | null }> {
	const current = await keys.current("token-pepper");
	const previous =
		current.version > 1 ? await keys.byVersion("token-pepper", current.version - 1) : null;
	return { current: current.key, previous };
}

async function identifierDigest(pepper: Pepper, normalisedIdentifier: string): Promise<string> {
	const digest = await crypto.subtle.sign("HMAC", pepper, utf8.encode(normalisedIdentifier));
	return encodeBase64Url(new Uint8Array(digest));
}

//an account identifier must never reach the rate bucket table in the clear (S-RATE-7)
export async function accountBucketKeyUnder(
	pepper: Pepper,
	routeName: string,
	normalisedIdentifier: string,
): Promise<string> {
	return ["account", routeName, await identifierDigest(pepper, normalisedIdentifier)].join(
		FIELD_SEPARATOR,
	);
}

export async function accountBucketKey(
	keys: KeyProvider,
	routeName: string,
	normalisedIdentifier: string,
): Promise<string> {
	return accountBucketKeyUnder(await currentPepper(keys), routeName, normalisedIdentifier);
}

//a stranger who names an account counts in a bucket of their own network and never in the owner's (S-RATE-12)
export async function accountAndAddressBucketKeyUnder(
	pepper: Pepper,
	routeName: string,
	normalisedIdentifier: string,
	ipAddress: string | null,
): Promise<string> {
	return [
		await accountBucketKeyUnder(pepper, routeName, normalisedIdentifier),
		addressNetworkOf(ipAddress, ACCOUNT_NETWORK_PREFIX_LENGTHS),
	].join(FIELD_SEPARATOR);
}

//one recipient's ceiling is shared by every route that mails the address a caller names (E-3859)
export async function mailCeilingBucketKeyUnder(
	pepper: Pepper,
	normalisedAddress: string,
): Promise<string> {
	return ["mail", await identifierDigest(pepper, normalisedAddress)].join(FIELD_SEPARATOR);
}

//a stranger who names an inbox spends the bucket of their own network and never the owner's (E-3859)
export async function mailRecipientBucketKeyUnder(
	pepper: Pepper,
	normalisedAddress: string,
	ipAddress: string | null,
): Promise<string> {
	return [
		await mailCeilingBucketKeyUnder(pepper, normalisedAddress),
		addressNetworkOf(ipAddress, ACCOUNT_NETWORK_PREFIX_LENGTHS),
	].join(FIELD_SEPARATOR);
}

//a failure counter lives beside the rate buckets under a key no rate bucket can carry (E-3667)
const FAILURE_COUNTER = "failures";

export function addressFailureCounterKey(routeName: string, ipAddress: string | null): string {
	return [FAILURE_COUNTER, addressBucketKey(routeName, ipAddress)].join(FIELD_SEPARATOR);
}

export async function accountFailureCounterKeyUnder(
	pepper: Pepper,
	routeName: string,
	normalisedIdentifier: string,
): Promise<string> {
	return [
		FAILURE_COUNTER,
		await accountBucketKeyUnder(pepper, routeName, normalisedIdentifier),
	].join(FIELD_SEPARATOR);
}
