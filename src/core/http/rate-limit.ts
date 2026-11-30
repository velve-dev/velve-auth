export interface BucketRule {
	readonly capacity: number;
	readonly refillPerSecond: number;
}

//a bucket the limiter cannot count against must never reach it (S-DEFAULT-3)
export function isUsableBucketRule(rule: unknown): rule is BucketRule {
	if (typeof rule !== "object" || rule === null) {
		return false;
	}
	const { capacity, refillPerSecond } = rule as Partial<BucketRule>;
	return (
		typeof capacity === "number" &&
		typeof refillPerSecond === "number" &&
		Number.isFinite(capacity) &&
		Number.isFinite(refillPerSecond) &&
		capacity >= 0 &&
		refillPerSecond >= 0
	);
}

export interface RateLimitRule {
	readonly perIpAddress: BucketRule | "none";
	readonly perAccount: BucketRule | "none";
}

//an account across every address may spend what twenty addresses may (E-3856)
const ACCOUNT_CEILING_IN_ADDRESSES = 20;

export function accountCeilingOf(rule: BucketRule): BucketRule {
	return {
		capacity: rule.capacity * ACCOUNT_CEILING_IN_ADDRESSES,
		refillPerSecond: rule.refillPerSecond * ACCOUNT_CEILING_IN_ADDRESSES,
	};
}

export type RateLimitScope =
	| { readonly kind: "ip_address"; readonly ipAddress: string | null }
	| { readonly kind: "account"; readonly accountIdentifier: string }
	| {
			readonly kind: "account_and_address";
			readonly accountIdentifier: string;
			readonly ipAddress: string | null;
	  };

export interface RateLimitRequest {
	readonly routeName: string;
	readonly rule: BucketRule;
	readonly scope: RateLimitScope;
}

export interface RateLimitDecision {
	readonly allowed: boolean;
	readonly retryAfterSeconds?: number;
}

export interface RateLimiter {
	consume(request: RateLimitRequest): Promise<RateLimitDecision>;
}
