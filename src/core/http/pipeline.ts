import type { ResolvedPendingAuthentication, Session } from "./caller.js";
import { type CookieCollector, type CookieInstruction, createCookieCollector } from "./cookies.js";
import { cookiePolicyOf, type HttpEnvironment, type LogLevel } from "./environment.js";
import { ConcealedError, toVisibleFailure, VelveError } from "./error-map.js";
import { assertOriginAllowed, isSameOriginRead } from "./origin.js";
import { type FailureScope, type ProofOfWorkGuard, proofOfWorkGuardOf } from "./proof-of-work.js";
import type { BucketRule, RateLimitScope } from "./rate-limit.js";
import {
	invocationOf,
	isReadingRoute,
	type RequestContext,
	type RouteMetadata,
	type RunnableRoute,
	readsOAuthStateCookie,
	readsPendingCookie,
} from "./route.js";

interface CallerTokens {
	readonly sessionToken: string | null;
	readonly pendingToken: string | null;
	readonly oauthStateToken: string | null;
}

export interface RouteCall {
	readonly origin: string | null;
	/** the `Sec-Fetch-Site` header, which a server call never carries */
	readonly fetchSite: string | null;
	readonly ipAddress: string | null;
	readonly userAgent: string | null;
	/** the solution a caller presents for a proof of work, read only where one is required */
	readonly proofOfWork: string | null;
	readonly readCallerTokens: () => CallerTokens;
	readonly readInput: () => Promise<unknown>;
}

type DeferredWork = () => Promise<unknown>;

const deferredByContext = new WeakMap<RequestContext, DeferredWork[]>();

//work deferred here starts only after the caller holds its answer (S-TIM-5)
export function deferUntilAnswered(context: RequestContext, work: DeferredWork): void {
	const deferred = deferredByContext.get(context);
	if (deferred === undefined) {
		throw new Error("Deferred work needs a request context the pipeline created");
	}
	deferred.push(work);
}

//a macrotask runs only once every continuation that hands the answer back has run
function startAfterAnswer(
	deferred: readonly DeferredWork[],
	routeName: string,
	environment: HttpEnvironment,
): void {
	if (deferred.length === 0) {
		return;
	}
	setTimeout(() => {
		for (const work of deferred) {
			//a failure here is logged for the operator and never reaches the caller
			work().catch(() => write(environment, "warn", "deferred work failed", { route: routeName }));
		}
	}, 0);
}

export interface RouteOutcome<Output> {
	readonly output: Output;
	readonly cookies: readonly CookieInstruction[];
}

async function consumeBucket(
	environment: HttpEnvironment,
	routeName: string,
	rule: BucketRule,
	scope: RateLimitScope,
): Promise<void> {
	const decision = await environment.rateLimiter.consume({ routeName, rule, scope });
	if (decision.allowed) {
		return;
	}
	throw decision.retryAfterSeconds === undefined
		? new VelveError("rate_limited")
		: new VelveError("rate_limited", { retryAfterSeconds: decision.retryAfterSeconds });
}

async function resolveSession(
	sessionToken: string | null,
	environment: HttpEnvironment,
): Promise<Session> {
	if (sessionToken === null) {
		throw new ConcealedError("cookie_absent");
	}
	return environment.callers.resolveSession(sessionToken);
}

async function resolvePending(
	pendingToken: string | null,
	environment: HttpEnvironment,
): Promise<ResolvedPendingAuthentication> {
	if (pendingToken === null) {
		throw new ConcealedError("pending_cookie_absent");
	}
	return environment.callers.resolvePending(pendingToken);
}

function assertSessionIsFresh(session: Session, environment: HttpEnvironment): void {
	const ageInSeconds = (environment.clock.now().getTime() - session.createdAt.getTime()) / 1000;
	if (ageInSeconds >= environment.freshnessWindowInSeconds) {
		throw new VelveError("freshness_required");
	}
}

interface AccountBucket {
	consume(normalisedIdentifier: string): Promise<void>;
	wasConsumed(): boolean;
	/** the identifier the handler counted against, which a failed sign-in is counted against too */
	consumedFor(): string | null;
}

//a sign-in is asked for its proof by both counters before the account bucket is drawn (E-3668)
async function spendProofOfWorkAfterFailures(
	route: RouteMetadata,
	call: RouteCall,
	environment: HttpEnvironment,
	accountIdentifier: string | null,
): Promise<void> {
	const gate = environment.proofOfWork;
	if (gate === undefined) {
		return;
	}
	const scope: FailureScope = { ipAddress: call.ipAddress, accountIdentifier };
	if (await gate.isRequiredAfterFailures(route.name, scope)) {
		await gate.spend(route.name, call.proofOfWork);
	}
}

//anyone may name an account here, so the owner's network keeps a bucket no stranger draws (S-RATE-12)
async function consumeAccountBuckets(
	route: RouteMetadata,
	call: RouteCall,
	environment: HttpEnvironment,
	rule: BucketRule,
	accountIdentifier: string,
): Promise<void> {
	await consumeBucket(
		environment,
		route.name,
		rule,
		route.caller === "anonymous"
			? { kind: "account_and_address", accountIdentifier, ipAddress: call.ipAddress }
			: { kind: "account", accountIdentifier },
	);
}

//the account key is the normalised identifier, formed before the user is resolved (E-116)
function createAccountBucket(
	route: RouteMetadata,
	call: RouteCall,
	environment: HttpEnvironment,
): AccountBucket {
	let consumedFor: string | null = null;
	const guard = proofOfWorkGuardOf(route);
	return {
		consume: async (normalisedIdentifier) => {
			consumedFor = normalisedIdentifier;
			if (guard?.when === "after_failures" && guard.counters === "address_and_account") {
				await spendProofOfWorkAfterFailures(route, call, environment, normalisedIdentifier);
			}
			const rule = route.rateLimit.perAccount;
			if (rule !== "none") {
				await consumeAccountBuckets(route, call, environment, rule, normalisedIdentifier);
			}
		},
		wasConsumed: () => consumedFor !== null,
		consumedFor: () => consumedFor,
	};
}

//a proof the route asks for on every call, or by address alone, is spent before the handler runs (E-3668)
async function spendProofOfWorkBeforeTheHandler(
	route: RouteMetadata,
	call: RouteCall,
	environment: HttpEnvironment,
): Promise<void> {
	const guard = proofOfWorkGuardOf(route);
	const gate = environment.proofOfWork;
	if (guard === null || gate === undefined) {
		return;
	}
	if (guard.when === "always") {
		await gate.spend(route.name, call.proofOfWork);
		return;
	}
	if (guard.counters === "address") {
		await spendProofOfWorkAfterFailures(route, call, environment, null);
	}
}

function countsAsAFailedSignIn(guard: ProofOfWorkGuard | null, cause: unknown): boolean {
	if (guard?.when !== "after_failures") {
		return false;
	}
	const answered = toVisibleFailure(cause).error.code;
	return guard.failures.some((counted) => counted === answered);
}

//a failed sign-in is counted before its answer leaves, and a counter that fails costs no answer (E-3667)
async function countFailedSignIn(
	route: RouteMetadata,
	call: RouteCall,
	environment: HttpEnvironment,
	accountBucket: AccountBucket,
	cause: unknown,
): Promise<void> {
	const gate = environment.proofOfWork;
	if (gate === undefined || !countsAsAFailedSignIn(proofOfWorkGuardOf(route), cause)) {
		return;
	}
	await gate
		.recordFailure(route.name, {
			ipAddress: call.ipAddress,
			accountIdentifier: accountBucket.consumedFor(),
		})
		.catch(() =>
			write(environment, "warn", "a failed sign-in was not counted", { route: route.name }),
		);
}

//a path that never drew the account bucket it declares would run unbounded, so it fails closed (E-3990)
function refusalOfAnUndrawnAccountBucket(
	route: RouteMetadata,
	accountBucket: AccountBucket,
	environment: HttpEnvironment,
): VelveError | null {
	if (route.rateLimit.perAccount === "none" || accountBucket.wasConsumed()) {
		return null;
	}
	write(environment, "error", "route declares an account rate limit it never consumed", {
		route: route.name,
	});
	return new VelveError("internal_error");
}

//one inbox takes a bounded number of mails however many networks name it, counted like an account (E-3859)
async function admitsMailTo(
	route: RouteMetadata,
	call: RouteCall,
	environment: HttpEnvironment,
	normalisedAddress: string,
): Promise<boolean> {
	const rule = route.rateLimit.perAccount;
	if (rule === "none") {
		return true;
	}
	const decision = await environment.rateLimiter.consume({
		routeName: route.name,
		rule,
		scope: { kind: "mail_recipient", address: normalisedAddress, ipAddress: call.ipAddress },
	});
	return decision.allowed;
}

async function createRequestContext(
	route: RouteMetadata,
	call: RouteCall,
	environment: HttpEnvironment,
	cookies: CookieCollector,
	accountBucket: AccountBucket,
	deferred: DeferredWork[],
): Promise<RequestContext> {
	const tokens = call.readCallerTokens();
	//a route that does not declare the cookie readable must see it as absent (S-CACHE-4)
	const pendingToken = readsPendingCookie(route) ? tokens.pendingToken : null;
	const oauthStateToken = readsOAuthStateCookie(route) ? tokens.oauthStateToken : null;
	const session =
		route.caller === "session" ? await resolveSession(tokens.sessionToken, environment) : null;
	if (session !== null && route.freshness === "required") {
		assertSessionIsFresh(session, environment);
	}
	const pending =
		route.caller === "pending" ? await resolvePending(pendingToken, environment) : null;
	await spendProofOfWorkBeforeTheHandler(route, call, environment);

	const context: RequestContext = {
		session,
		pending,
		sessionToken: tokens.sessionToken,
		pendingToken,
		oauthStateToken,
		ipAddress: call.ipAddress,
		userAgent: call.userAgent,
		cookies,
		plugin: environment.pluginContextOf(route),
		enforceAccountRateLimit: accountBucket.consume,
		admitsMailTo: (normalisedAddress) => admitsMailTo(route, call, environment, normalisedAddress),
		enforceAddressRateLimitOf: (routeName, rule) =>
			rule.perIpAddress === "none"
				? Promise.resolve()
				: consumeBucket(environment, routeName, rule.perIpAddress, {
						kind: "ip_address",
						ipAddress: call.ipAddress,
					}),
	};
	deferredByContext.set(context, deferred);
	return context;
}

async function enforceIpAddressRateLimit(
	route: RouteMetadata,
	call: RouteCall,
	environment: HttpEnvironment,
): Promise<void> {
	const rule = route.rateLimit.perIpAddress;
	if (rule !== "none") {
		await consumeBucket(environment, route.name, rule, {
			kind: "ip_address",
			ipAddress: call.ipAddress,
		});
	}
}

//a logger that throws must not cost the caller its answer
function write(
	environment: HttpEnvironment,
	level: LogLevel,
	message: string,
	fields: Readonly<Record<string, unknown>>,
): void {
	try {
		environment.log(level, message, fields);
	} catch {
		return;
	}
}

export function toLoggedFailure(
	cause: unknown,
	routeName: string,
	environment: HttpEnvironment,
): VelveError {
	const failure = toVisibleFailure(cause);
	const fields = { route: routeName, reason: failure.loggedReason, ...failure.diagnostic };
	write(
		environment,
		failure.error.httpStatus >= 500 ? "error" : "warn",
		"request rejected",
		fields,
	);
	return failure.error;
}

export async function runRoute<Output>(
	route: RunnableRoute<Output>,
	call: RouteCall,
	environment: HttpEnvironment,
): Promise<RouteOutcome<Output>> {
	if (route.originCheck === "checked" && !isSameOriginRead(call, isReadingRoute(route))) {
		assertOriginAllowed(call.origin, environment.origins);
	}
	await enforceIpAddressRateLimit(route, call, environment);

	const cookies = createCookieCollector(cookiePolicyOf(environment));
	const accountBucket = createAccountBucket(route, call, environment);
	const deferred: DeferredWork[] = [];
	let handlerReached = false;
	const resolveContext = async (): Promise<RequestContext> => {
		const context = await createRequestContext(
			route,
			call,
			environment,
			cookies,
			accountBucket,
			deferred,
		);
		handlerReached = true;
		return context;
	};

	//the account bucket bounds failed attempts, so it is checked after a throw as well
	const undrawn = () =>
		handlerReached ? refusalOfAnUndrawnAccountBucket(route, accountBucket, environment) : null;
	let output: Output;
	try {
		output = await invocationOf(route)(await call.readInput(), resolveContext);
	} catch (cause) {
		await countFailedSignIn(route, call, environment, accountBucket, cause);
		throw undrawn() ?? cause;
	} finally {
		startAfterAnswer(deferred, route.name, environment);
	}
	const refusal = undrawn();
	if (refusal !== null) {
		throw refusal;
	}
	return { output, cookies: cookies.collect() };
}
