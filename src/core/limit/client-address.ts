import {
	canonicalIpAddress,
	type IpAddressPrefixLengths,
	ipAddressNetwork,
} from "../net/ip-address.js";

const WHOLE_ADDRESS: IpAddressPrefixLengths = { ipv4: 32, ipv6: 128 };
const PREFIX_LENGTH = /^\d{1,3}$/;

interface TrustedRange {
	readonly prefixLengths: IpAddressPrefixLengths;
	readonly network: string;
}

function trustedRange(entry: string): TrustedRange | null {
	const separator = entry.lastIndexOf("/");
	if (separator === -1) {
		const network = ipAddressNetwork(entry, WHOLE_ADDRESS);
		return network === null ? null : { prefixLengths: WHOLE_ADDRESS, network };
	}

	const base = entry.slice(0, separator);
	const written = entry.slice(separator + 1);
	const canonical = canonicalIpAddress(base);
	if (canonical === null || !PREFIX_LENGTH.test(written)) {
		return null;
	}

	const prefixLength = Number(written);
	const widest = canonical.includes(":") ? WHOLE_ADDRESS.ipv6 : WHOLE_ADDRESS.ipv4;
	if (prefixLength > widest) {
		return null;
	}

	const prefixLengths: IpAddressPrefixLengths = { ipv4: prefixLength, ipv6: prefixLength };
	const network = ipAddressNetwork(base, prefixLengths);
	return network === null ? null : { prefixLengths, network };
}

//a proxy entry that does not parse must match nothing (S-RATE-3)
function isTrustedProxy(address: string, trustedProxies: readonly string[]): boolean {
	return trustedProxies.some((entry) => {
		const range = trustedRange(entry);
		return range !== null && ipAddressNetwork(address, range.prefixLengths) === range.network;
	});
}

const BRACKETED_IPV6 = /^\[([^\]]+)\](?::\d{1,5})?$/;
const IPV4_WITH_PORT = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/;

//several platforms and proxies write the port beside the address, and the port names no client (E-3860)
export function withoutPort(address: string): string {
	const trimmed = address.trim();
	const bare = BRACKETED_IPV6.exec(trimmed)?.[1] ?? IPV4_WITH_PORT.exec(trimmed)?.[1];
	return bare ?? address;
}

function claimedAddresses(forwardedFor: string | null): readonly string[] {
	return (forwardedFor ?? "")
		.split(",")
		.map((claimed) => withoutPort(claimed.trim()))
		.filter((claimed) => claimed !== "");
}

//the forwarded header may move the bucket only for a connection from a trusted proxy (S-RATE-3)
export function resolveClientAddress(
	connectionAddress: string | null,
	forwardedFor: string | null,
	trustedProxies: readonly string[],
): string | null {
	if (connectionAddress === null || !isTrustedProxy(connectionAddress, trustedProxies)) {
		return connectionAddress;
	}

	const claimed = claimedAddresses(forwardedFor);
	for (let hop = claimed.length - 1; hop >= 0; hop -= 1) {
		const address = claimed[hop] ?? "";
		if (!isTrustedProxy(address, trustedProxies)) {
			return address;
		}
	}
	return connectionAddress;
}
