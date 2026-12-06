import type { Driver } from "../db/driver.js";
import { qualifiedTableName } from "../db/identifier.js";
import type { RateLimitRule } from "../http/rate-limit.js";
import type { IdentityConfiguration, UsernameRules } from "./configuration.js";
import { normaliseEmailForLookup, normaliseUsername, type UsernameRejection } from "./normalise.js";

export interface ResolvedUserIdentity {
	readonly id: string;
	readonly email: string | null;
	readonly username: string | null;
	readonly emailVerified: boolean;
	readonly disabled: boolean;
}

export interface UserLookup {
	readonly driver: Driver;
	readonly schema: string;
	readonly configuration: IdentityConfiguration;
	readonly identifier: string;
}

export interface UsernameLookup {
	readonly driver: Driver;
	readonly schema: string;
	readonly rules: UsernameRules;
	readonly candidate: string;
}

export interface UsernameAvailability {
	readonly available: boolean;
	readonly reason?: UsernameRejection | "taken";
}

interface UserRow {
	readonly id: string;
	readonly email: string | null;
	readonly username: string | null;
	readonly email_verified: boolean;
	readonly disabled: boolean;
}

//a rejected identifier must bind a string like an accepted one (S-TIM-1)
const MATCHES_NO_ACCOUNT = "";

function emailPredicateValue(
	configuration: IdentityConfiguration,
	identifier: string,
): string | null {
	if (configuration.mode === "username") {
		return null;
	}
	const normalised = normaliseEmailForLookup(identifier);
	return normalised.accepted ? normalised.value : MATCHES_NO_ACCOUNT;
}

function usernamePredicateValue(
	configuration: IdentityConfiguration,
	identifier: string,
): string | null {
	if (configuration.username === undefined) {
		return null;
	}
	const normalised = normaliseUsername(identifier, configuration.username);
	return normalised.accepted ? normalised.value.usernameKey : MATCHES_NO_ACCOUNT;
}

//one statement always runs so a rejected identifier costs the same round trip (S-ENUM-1)
export async function findUserByIdentifier(
	lookup: UserLookup,
): Promise<ResolvedUserIdentity | null> {
	const table = qualifiedTableName(lookup.schema, "user");
	const [row] = await lookup.driver.query<UserRow>(
		`SELECT id,
		        email,
		        username,
		        (email_verified_at IS NOT NULL) AS email_verified,
		        (disabled_at IS NOT NULL) AS disabled
		 FROM ${table}
		 WHERE email = $1 OR username_key = $2
		 ORDER BY (email = $1) IS TRUE DESC, created_at, id
		 LIMIT 1`,
		[
			emailPredicateValue(lookup.configuration, lookup.identifier),
			usernamePredicateValue(lookup.configuration, lookup.identifier),
		],
	);
	if (row === undefined) {
		return null;
	}
	return {
		id: row.id,
		email: row.email,
		username: row.username,
		emailVerified: row.email_verified,
		disabled: row.disabled,
	};
}

//usernames are enumerable by design and the rate limit belongs to the route (S-ENUM-8)
/** the route that answers whether a name is free, whose address bucket every answer of a taken name draws */
export const USERNAME_AVAILABILITY_ROUTE = "username.isAvailable";

export const USERNAME_AVAILABILITY_LIMIT: RateLimitRule = {
	perIpAddress: { capacity: 10, refillPerSecond: 10 / 60 },
	perAccount: "none",
};

export async function usernameAvailability(lookup: UsernameLookup): Promise<UsernameAvailability> {
	const normalised = normaliseUsername(lookup.candidate, lookup.rules);
	if (!normalised.accepted) {
		return { available: false, reason: normalised.rejection };
	}
	const table = qualifiedTableName(lookup.schema, "user");
	const rows = await lookup.driver.query<{ readonly taken: number }>(
		`SELECT 1 AS taken FROM ${table} WHERE username_key = $1 LIMIT 1`,
		[normalised.value.usernameKey],
	);
	return rows.length === 0 ? { available: true } : { available: false, reason: "taken" };
}
