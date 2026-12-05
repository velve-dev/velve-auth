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
	accountAndAddressBucketKeyUnder,
	accountBucketKeyUnder,
	addressBucketKey,
	mailCeilingBucketKeyUnder,
	mailRecipientBucketKeyUnder,
	type Pepper,
	peppersOf,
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

//an account across every network may spend what twenty networks may (E-3856)
const ACCOUNT_CEILING_IN_NETWORKS = 20;

//an inbox across every network takes what four networks may send it (E-3859)
const MAIL_CEILING_IN_NETWORKS = 4;

interface Ceiling {
	readonly bucketKey: string;
	readonly rule: BucketRule;
}

function ceilingOf(rule: BucketRule, networks: number): BucketRule {
	return {
		capacity: rule.capacity * networks,
		refillPerSecond: rule.refillPerSecond * networks,
	};
}

//a draw under the pepper before a rotation only counts against a bucket that still stands (E-3993)
interface Draw {
	readonly bucketKey: string;
	readonly rule: BucketRule;
	readonly standingOnly: boolean;
}

export function createRateLimiter(options: RateLimiterOptions): RateLimiter {
	const store = createTokenBucketStore({ driver: options.driver, schema: options.schema });
	const watch = options.config?.routeFlood;
	const floodCounter = watch === undefined ? null : createRouteFloodCounter(watch);

	async function ownKeyUnder(pepper: Pepper, routeName: string, scope: RateLimitScope) {
		switch (scope.kind) {
			case "ip_address":
				return addressBucketKey(routeName, scope.ipAddress);
			case "account_and_address":
				return accountAndAddressBucketKeyUnder(
					pepper,
					routeName,
					scope.accountIdentifier,
					scope.ipAddress,
				);
			case "mail_recipient":
				return mailRecipientBucketKeyUnder(pepper, scope.address, scope.ipAddress);
			case "account":
				return accountBucketKeyUnder(pepper, routeName, scope.accountIdentifier);
		}
	}

	//an account across every network may spend what twenty networks may (E-3856)
	//an inbox across every network may receive what four networks may (E-3859)
	async function ceilingUnder(pepper: Pepper, request: RateLimitRequest): Promise<Ceiling | null> {
		const { scope } = request;
		if (scope.kind === "account_and_address") {
			return {
				bucketKey: await accountBucketKeyUnder(pepper, request.routeName, scope.accountIdentifier),
				rule: ceilingOf(request.rule, ACCOUNT_CEILING_IN_NETWORKS),
			};
		}
		if (scope.kind === "mail_recipient") {
			return {
				bucketKey: await mailCeilingBucketKeyUnder(pepper, scope.address),
				rule: ceilingOf(request.rule, MAIL_CEILING_IN_NETWORKS),
			};
		}
		return null;
	}

	async function drawsUnder(
		pepper: Pepper,
		request: RateLimitRequest,
		standingOnly: boolean,
	): Promise<readonly Draw[]> {
		const own = {
			bucketKey: await ownKeyUnder(pepper, request.routeName, request.scope),
			rule: request.rule,
			standingOnly,
		};
		const ceiling = await ceilingUnder(pepper, request);
		return ceiling === null ? [own] : [own, { ...ceiling, standingOnly }];
	}

	//after a rotation of the token pepper the buckets named under the one before still count (E-3993)
	async function drawsFor(request: RateLimitRequest): Promise<readonly Draw[]> {
		if (request.scope.kind === "ip_address") {
			return [
				{
					bucketKey: addressBucketKey(request.routeName, request.scope.ipAddress),
					rule: request.rule,
					standingOnly: false,
				},
			];
		}
		const peppers = await peppersOf(options.keys);
		const current = await drawsUnder(peppers.current, request, false);
		return peppers.previous === null
			? current
			: [...current, ...(await drawsUnder(peppers.previous, request, true))];
	}

	async function drawOne(entry: Draw, observedAt: Date): Promise<RateLimitDecision | null> {
		const input = {
			bucketKey: entry.bucketKey,
			capacity: entry.rule.capacity,
			refillPerSecond: entry.rule.refillPerSecond,
			lifetimeInSeconds: bucketLifetimeInSeconds(entry.rule),
			observedAt,
		};
		const tokens = entry.standingOnly ? await store.drawIfStanding(input) : await store.draw(input);
		return tokens === null ? null : decisionFor(tokens, entry.rule);
	}

	//a request one bucket refuses gives the tokens the others took back, so a refusal takes none (E-3856)
	async function drawEach(draws: readonly Draw[], observedAt: Date): Promise<RateLimitDecision> {
		const taken: Draw[] = [];
		for (const entry of draws) {
			const decision = await drawOne(entry, observedAt);
			if (decision === null) {
				continue;
			}
			if (!decision.allowed) {
				for (const given of taken) {
					await store.giveBack({ bucketKey: given.bucketKey, capacity: given.rule.capacity });
				}
				return decision;
			}
			taken.push(entry);
		}
		return { allowed: true };
	}

	return {
		async consume(request) {
			const observedAt = options.clock.now();
			if (request.scope.kind === "ip_address") {
				floodCounter?.observe(request.routeName, observedAt);
			}
			return drawEach(await drawsFor(request), observedAt);
		},
	};
}
