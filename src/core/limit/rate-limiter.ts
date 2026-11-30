import type { Driver } from "../db/driver.js";
import type { Clock } from "../http/environment.js";
import type {
	BucketRule,
	RateLimitDecision,
	RateLimiter,
	RateLimitRequest,
	RateLimitScope,
} from "../http/rate-limit.js";
import type { KeyProvider } from "../keys/provider.js";
import {
	accountAndAddressBucketKey,
	accountBucketKey,
	addressBucketKey,
	mailRecipientBucketKey,
} from "./bucket-key.js";
import { createRouteFloodCounter, type RouteFloodWatch } from "./route-flood.js";
import { createTokenBucketStore } from "./token-bucket-store.js";

export interface RateLimiterConfig {
	readonly routeFlood?: RouteFloodWatch;
}

export interface RateLimiterOptions {
	readonly driver: Driver;
	readonly keys: KeyProvider;
	readonly schema: string;
	readonly clock: Clock;
	readonly config?: RateLimiterConfig;
}

const SHORTEST_BUCKET_LIFETIME_IN_SECONDS = 60;

//a bucket that takes longer than a day to refill would be a lockout (E-385)
const LONGEST_BUCKET_LIFETIME_IN_SECONDS = 86_400;

//a bucket row must outlive the time its bucket needs to refill from empty (E-385)
function bucketLifetimeInSeconds(rule: BucketRule): number {
	const untilFull = rule.capacity / rule.refillPerSecond;
	if (!Number.isFinite(untilFull) || untilFull > LONGEST_BUCKET_LIFETIME_IN_SECONDS) {
		return LONGEST_BUCKET_LIFETIME_IN_SECONDS;
	}
	return Math.max(SHORTEST_BUCKET_LIFETIME_IN_SECONDS, Math.ceil(untilFull));
}

//a refusal without a retry hint is already an answer a caller must handle (E-166)
function secondsUntilNextToken(tokens: number, refillPerSecond: number): number | null {
	if (!Number.isFinite(refillPerSecond) || refillPerSecond <= 0) {
		return null;
	}
	//a refused draw left the level at one above what it returned (E-3857)
	return Math.max(1, Math.ceil(-tokens / refillPerSecond));
}

function decisionFor(tokens: number, rule: BucketRule): RateLimitDecision {
	if (tokens >= 0) {
		return { allowed: true };
	}
	const retryAfterSeconds = secondsUntilNextToken(tokens, rule.refillPerSecond);
	return retryAfterSeconds === null ? { allowed: false } : { allowed: false, retryAfterSeconds };
}

//an account across every address may spend what twenty address networks may (E-3856)
const ACCOUNT_CEILING_IN_NETWORKS = 20;

function accountCeilingOf(rule: BucketRule): BucketRule {
	return {
		capacity: rule.capacity * ACCOUNT_CEILING_IN_NETWORKS,
		refillPerSecond: rule.refillPerSecond * ACCOUNT_CEILING_IN_NETWORKS,
	};
}

export function createRateLimiter(options: RateLimiterOptions): RateLimiter {
	const store = createTokenBucketStore({ driver: options.driver, schema: options.schema });
	const watch = options.config?.routeFlood;
	const floodCounter = watch === undefined ? null : createRouteFloodCounter(watch);

	async function bucketKeyFor(routeName: string, scope: RateLimitScope): Promise<string> {
		switch (scope.kind) {
			case "ip_address":
				return addressBucketKey(routeName, scope.ipAddress);
			case "account_and_address":
				return accountAndAddressBucketKey(
					options.keys,
					routeName,
					scope.accountIdentifier,
					scope.ipAddress,
				);
			case "mail_recipient":
				return mailRecipientBucketKey(options.keys, scope.address);
			case "account":
				return accountBucketKey(options.keys, routeName, scope.accountIdentifier);
		}
	}

	async function draw(
		bucketKey: string,
		rule: BucketRule,
		observedAt: Date,
	): Promise<RateLimitDecision> {
		const tokens = await store.draw({
			bucketKey,
			capacity: rule.capacity,
			refillPerSecond: rule.refillPerSecond,
			lifetimeInSeconds: bucketLifetimeInSeconds(rule),
			observedAt,
		});
		return decisionFor(tokens, rule);
	}

	//a request the ceiling refuses gives the caller's own token back, so a refusal takes none (E-3856)
	async function drawOwnThenCeiling(
		request: RateLimitRequest,
		accountIdentifier: string,
		observedAt: Date,
	): Promise<RateLimitDecision> {
		const ownKey = await bucketKeyFor(request.routeName, request.scope);
		const own = await draw(ownKey, request.rule, observedAt);
		if (!own.allowed) {
			return own;
		}
		const ceilingKey = await bucketKeyFor(request.routeName, {
			kind: "account",
			accountIdentifier,
		});
		const ceiling = await draw(ceilingKey, accountCeilingOf(request.rule), observedAt);
		if (!ceiling.allowed) {
			await store.giveBack({ bucketKey: ownKey, capacity: request.rule.capacity });
		}
		return ceiling;
	}

	return {
		async consume(request) {
			const observedAt = options.clock.now();
			if (request.scope.kind === "ip_address") {
				floodCounter?.observe(request.routeName, observedAt);
			}
			if (request.scope.kind === "account_and_address") {
				return drawOwnThenCeiling(request, request.scope.accountIdentifier, observedAt);
			}
			return draw(await bucketKeyFor(request.routeName, request.scope), request.rule, observedAt);
		},
	};
}
