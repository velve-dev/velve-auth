import type { EmailConfig } from "../auth/config.js";
import type { SignInResult, SignUpResult } from "../auth/results.js";
import { addressAndEitherIdentifier, type RouteServices } from "../auth/routes.js";
import type { IdentityMode } from "../db/migrations/identity-mode.js";
import { ConcealedError } from "../http/error-map.js";
import { guardedByProofOfWork } from "../http/proof-of-work.js";
import type { RateLimitRule } from "../http/rate-limit.js";
import { type AnyRoute, defineRoute, type RequestContext } from "../http/route.js";
import { object, string } from "../http/validators.js";
import type { IdentityConfiguration } from "../identity/configuration.js";
import { redeemChange, redeemVerification, requestChange, requestVerification } from "./address.js";
import type { FlowEnvironment } from "./environment.js";
import { redeemMagicLink, requestMagicLink } from "./magic-link.js";
import { redeemReset, redeemResetWithRecoveryCode, requestReset } from "./reset.js";
import type {
	ChangedUser,
	EmailNamespace,
	MagicLinkNamespace,
	MailedPasswordNamespace,
	RecoveryPasswordNamespace,
	RedeemResetResult,
	SignUpNamespace,
} from "./results.js";
import { signUp } from "./sign-up.js";

//a field the mode does not read must be refused rather than ignored
function identityFieldsOf(identity: IdentityConfiguration) {
	return identity.mode === "email"
		? { email: string() }
		: identity.mode === "username"
			? { username: string() }
			: { email: string(), username: string() };
}

function signInLookupOf(identity: IdentityConfiguration) {
	return identity.mode === "email"
		? { email: string() }
		: identity.mode === "username"
			? { username: string() }
			: { emailOrUsername: string() };
}

interface SubmittedIdentifiers {
	readonly email?: string | undefined;
	readonly username?: string | undefined;
	readonly emailOrUsername?: string | undefined;
}

function identifiersIn(input: SubmittedIdentifiers): {
	readonly email?: string;
	readonly username?: string;
} {
	return {
		...(input.email === undefined ? {} : { email: input.email }),
		...(input.username === undefined ? {} : { username: input.username }),
	};
}

function lookupIn(input: SubmittedIdentifiers): string {
	return input.emailOrUsername ?? input.email ?? input.username ?? "";
}

function addressAndAccount(services: RouteServices): RateLimitRule {
	return {
		perIpAddress: services.rateLimit.perIpAddress,
		perAccount: services.rateLimit.perAccount,
	};
}

function addressOnly(services: RouteServices): RateLimitRule {
	return { perIpAddress: services.rateLimit.perIpAddress, perAccount: "none" };
}

const ANONYMOUS_ERRORS = ["invalid_input", "rate_limited", "origin_not_allowed"] as const;
const MAILING_REQUEST_ERRORS = [...ANONYMOUS_ERRORS, "proof_of_work_required"] as const;

//a request that writes an account or mails an address asks for a proof on every call (S-RATE-11)
const ON_EVERY_CALL = { when: "always" } as const;
const SESSION_ERRORS = [
	"invalid_input",
	"session_required",
	"account_disabled",
	"rate_limited",
	"origin_not_allowed",
] as const;

function requireSessionOwner(context: RequestContext): string {
	if (context.session === null) {
		throw new ConcealedError("cookie_absent");
	}
	return context.session.userId;
}

/** the email flow routes that exist in every identity mode */
function routesInEveryMode(environment: FlowEnvironment, email: EmailConfig | undefined) {
	const { services } = environment;
	const flow = { environment, email };

	const withPassword = defineRoute({
		name: "signUp.withPassword",
		method: "POST",
		path: "/sign-up",
		input: object({ ...identityFieldsOf(services.identity), password: string() }),
		errors: [
			"invalid_input",
			"password_unacceptable",
			"username_taken",
			"username_invalid",
			"rate_limited",
			"origin_not_allowed",
			"proof_of_work_required",
		] as const,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressAndAccount(services),
		handler: async (input, context): Promise<SignUpResult> =>
			signUp(flow, context, { identifiers: identifiersIn(input), password: input.password }),
	});
	guardedByProofOfWork(withPassword, ON_EVERY_CALL);

	const withoutPassword = defineRoute({
		name: "signUp.withoutPassword",
		method: "POST",
		path: "/sign-up/passwordless",
		input: object(identityFieldsOf(services.identity)),
		errors: [
			"invalid_input",
			"username_taken",
			"username_invalid",
			"rate_limited",
			"origin_not_allowed",
			"proof_of_work_required",
		] as const,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressAndAccount(services),
		handler: async (input, context): Promise<SignUpResult> =>
			signUp(flow, context, { identifiers: identifiersIn(input), password: null }),
	});
	guardedByProofOfWork(withoutPassword, ON_EVERY_CALL);

	const withRecoveryCode = defineRoute({
		name: "password.redeemResetWithRecoveryCode",
		method: "POST",
		path: "/password/redeem-reset-with-recovery-code",
		input: object({
			...signInLookupOf(services.identity),
			recoveryCode: string(),
			newPassword: string(),
		}),
		errors: [
			"invalid_input",
			"invalid_recovery_code",
			"password_unacceptable",
			"rate_limited",
			"origin_not_allowed",
		] as const,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressAndEitherIdentifier(services),
		handler: async (input, context): Promise<RedeemResetResult> =>
			redeemResetWithRecoveryCode(environment, context, {
				identifier: lookupIn(input),
				recoveryCode: input.recoveryCode,
				newPassword: input.newPassword,
			}),
	});

	return [withPassword, withoutPassword, withRecoveryCode] as const;
}

/** the eight email flow routes that carry an address, absent in mode `username` */
function routesThatNeedAnAddress(environment: FlowEnvironment, email: EmailConfig) {
	const { services } = environment;

	const magicLinkRequest = defineRoute({
		name: "signIn.magicLink.request",
		method: "POST",
		path: "/sign-in/magic-link/request",
		input: object({ email: string() }),
		errors: MAILING_REQUEST_ERRORS,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressAndAccount(services),
		//the request answers void as a sent flag would be the enumeration answer
		handler: async (input, context): Promise<void> =>
			requestMagicLink(environment, email, context, input),
	});
	guardedByProofOfWork(magicLinkRequest, ON_EVERY_CALL);

	const magicLinkRedeem = defineRoute({
		name: "signIn.magicLink.redeem",
		method: "POST",
		path: "/sign-in/magic-link/redeem",
		input: object({ token: string() }),
		errors: ["invalid_input", "invalid_token", "rate_limited", "origin_not_allowed"] as const,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressOnly(services),
		handler: async (input, context): Promise<SignInResult> =>
			redeemMagicLink(environment, context, input),
	});

	const verificationRequest = defineRoute({
		name: "email.requestVerification",
		method: "POST",
		path: "/email/request-verification",
		input: object({}),
		errors: [...SESSION_ERRORS, "address_not_mailable"] as const,
		caller: "session",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressAndAccount(services),
		handler: async (_input, context): Promise<void> =>
			requestVerification(environment, email, context, requireSessionOwner(context)),
	});

	const verificationRedeem = defineRoute({
		name: "email.redeemVerification",
		method: "POST",
		path: "/email/redeem-verification",
		input: object({ token: string() }),
		errors: ["invalid_input", "invalid_token", "rate_limited", "origin_not_allowed"] as const,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressOnly(services),
		handler: async (input, context): Promise<ChangedUser> =>
			redeemVerification(environment, context, input),
	});

	const changeRequest = defineRoute({
		name: "email.requestChange",
		method: "POST",
		path: "/email/request-change",
		input: object({ newEmail: string() }),
		errors: [...SESSION_ERRORS, "freshness_required"] as const,
		caller: "session",
		freshness: "required",
		originCheck: "checked",
		rateLimit: addressAndAccount(services),
		handler: async (input, context): Promise<void> =>
			requestChange(environment, email, context, requireSessionOwner(context), input),
	});

	const changeRedeem = defineRoute({
		name: "email.redeemChange",
		method: "POST",
		path: "/email/redeem-change",
		input: object({ token: string() }),
		errors: ["invalid_input", "invalid_token", "rate_limited", "origin_not_allowed"] as const,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressOnly(services),
		handler: async (input, context): Promise<ChangedUser> =>
			redeemChange(environment, context, input),
	});

	const resetRequest = defineRoute({
		name: "password.requestReset",
		method: "POST",
		path: "/password/request-reset",
		input: object({ email: string() }),
		errors: MAILING_REQUEST_ERRORS,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressAndAccount(services),
		handler: async (input, context): Promise<void> =>
			requestReset(environment, email, context, input),
	});
	guardedByProofOfWork(resetRequest, ON_EVERY_CALL);

	const resetRedeem = defineRoute({
		name: "password.redeemReset",
		method: "POST",
		path: "/password/redeem-reset",
		input: object({ token: string(), newPassword: string() }),
		errors: [
			"invalid_input",
			"invalid_token",
			"password_unacceptable",
			"rate_limited",
			"origin_not_allowed",
		] as const,
		caller: "anonymous",
		freshness: "not_required",
		originCheck: "checked",
		rateLimit: addressOnly(services),
		handler: async (input, context): Promise<RedeemResetResult> =>
			redeemReset(environment, context, input),
	});

	return [
		magicLinkRequest,
		magicLinkRedeem,
		verificationRequest,
		verificationRedeem,
		changeRequest,
		changeRedeem,
		resetRequest,
		resetRedeem,
	] as const;
}

/** every route the email flows can contribute, in the order they are assembled */
export type EmailFlowRouteTable = readonly [
	...ReturnType<typeof routesInEveryMode>,
	...ReturnType<typeof routesThatNeedAnAddress>,
];

//adding a mailed route must change this file and never the assembly
export function emailFlowRoutes(services: RouteServices): readonly AnyRoute[] {
	const environment: FlowEnvironment = {
		services,
		semaphore: services.kdfSemaphore,
	};
	const email = services.email;
	//a route the mode does not have must not exist rather than be refused
	return email === undefined || services.identity.mode === "username"
		? routesInEveryMode(environment, email)
		: [...routesInEveryMode(environment, email), ...routesThatNeedAnAddress(environment, email)];
}

/** the namespaces the email flows add to `VelveAuth<M>`, absent in mode `username` */
export type EmailFlowSurface<M extends IdentityMode> = {
	readonly signUp: SignUpNamespace<M>;
	readonly password: RecoveryPasswordNamespace<M>;
} & (M extends "email" | "username_email"
	? {
			readonly signIn: { readonly magicLink: MagicLinkNamespace };
			readonly email: EmailNamespace;
			readonly password: MailedPasswordNamespace;
		}
	: unknown);
