import type { EmailConfig } from "../auth/config.js";
import { refuseUnlessTheCallingSessionStandsUnderTheLock } from "../auth/routes.js";
import { createOneTimeTokenRepository } from "../db/repositories/token.js";
import { ConcealedError, VelveError } from "../http/error-map.js";
import type { RequestContext } from "../http/route.js";
import { normaliseEmail } from "../identity/normalise.js";
import { tellAfterSessionCreate } from "../plugin/sign-in.js";
import { recordSealLater } from "../security-state/runtime.js";
import type { IssuedSession } from "../session/service.js";
import { ONE_TIME_TOKEN_PURPOSES } from "../token/purpose.js";
import {
	mailableAddressOf,
	mintArtefact,
	redeemOrRefuse,
	sendNoticeOrSkip,
	sendOrUndo,
	UnmailableRecipient,
} from "./artefact.js";
import { confirmAddress } from "./confirmation.js";
import {
	accountOrDisabledOfRedemption,
	DisabledRedemption,
	type FlowEnvironment,
	mailerOf,
	observedIn,
	readAccountOfSession,
	readUserOrRefuse,
	refuseADisabledAccount,
	sessionOfCaller,
	trustedProvidersOf,
} from "./environment.js";
import type { ChangedUser } from "./results.js";

//the address in a change token is normalised when minted and checked again when redeemed
const CHANGED_ADDRESS = "email";

//a link minted under an older rule must not write an address the request would refuse now (E-3980)
function addressIn(payload: Readonly<Record<string, unknown>> | null): string {
	const address = payload?.[CHANGED_ADDRESS];
	if (typeof address !== "string") {
		throw new ConcealedError("token_not_found");
	}
	const normalised = normaliseEmail(address);
	if (!normalised.accepted || normalised.value !== address) {
		throw new ConcealedError("token_not_found");
	}
	return address;
}

//an address parameter here would be an enumeration interface behind a session
export async function requestVerification(
	environment: FlowEnvironment,
	email: EmailConfig,
	context: RequestContext,
	userId: string,
): Promise<void> {
	const user = await readAccountOfSession(environment, userId);
	const address = user.email;
	if (address === null) {
		throw new VelveError("invalid_input");
	}
	await context.enforceAccountRateLimit(address);
	const { driver } = environment.services;
	const minted = await driver.transaction(async (transaction) => {
		const artefact = await mintArtefact(transaction, environment.services, {
			purpose: "email_verify",
			subject: { userId: user.id },
			accountEmail: address,
		});
		//the link is minted first as one_time_token precedes velve.user, and kept only while the asking session stands (E-3953)
		await refuseUnlessTheCallingSessionStandsUnderTheLock(
			environment.services,
			transaction,
			context.session,
		);
		return artefact;
	});
	await sendOrUndo(mailerOf(environment, email), minted, {
		kind: "email_verification",
		to: address,
		userId: user.id,
		token: minted.token,
		expiresAt: minted.expiresAt,
	}).catch((failure: unknown) => {
		//the link to an address 2.x stored with list syntax is spent and the owner told to change it (E-3968)
		throw failure instanceof UnmailableRecipient ? new VelveError("address_not_mailable") : failure;
	});
}

export async function redeemVerification(
	environment: FlowEnvironment,
	context: RequestContext,
	input: { readonly token: string },
): Promise<ChangedUser> {
	const { driver, schema } = environment.services;
	const confirmingSession = await sessionOfCaller(environment, context);

	const redemption = await driver.transaction(async (transaction) => {
		const redeemed = await redeemOrRefuse(transaction, environment.services, {
			token: input.token,
			purpose: "email_verify",
		});
		const account = await accountOrDisabledOfRedemption(environment, transaction, redeemed);
		//a token presented for a disabled account stays spent once it is enabled again (E-2880)
		if (account instanceof DisabledRedemption) {
			return account;
		}
		//the confirmation link is one of the two ways an address is first confirmed (S-LINK-4)
		const confirmed = await confirmAddress({
			transaction,
			schema,
			pluginRuntime: environment.services.pluginRuntime,
			sessions: environment.services.sessions,
			actor: account.actor,
			confirmingSession,
			newEmail: null,
			trustedProviders: trustedProvidersOf(environment),
			securityState: environment.services.securityState,
			spent: redeemed.spent,
			replacesTheConfirmingSession: {
				presentedToken: context.sessionToken,
				observed: observedIn(context),
			},
		});
		return { userId: account.user.id, confirmed };
	});
	if (redemption instanceof DisabledRedemption) {
		recordSealLater(environment.services.securityState, redemption.toRecord, "token_redemption");
		refuseADisabledAccount();
	}
	const { userId, confirmed } = redemption;
	recordSealLater(environment.services.securityState, confirmed.toRecord, "token_redemption");
	const replaced = await answerWithTheReplacingSession(environment, context, confirmed.replacing);

	return { user: await readUserOrRefuse(environment, driver, userId), ...replaced };
}

//a first confirmation replaced the session it was redeemed in, and the hooks hear of it once it committed (E-3950)
async function answerWithTheReplacingSession(
	environment: FlowEnvironment,
	context: RequestContext,
	replacing: IssuedSession | null,
): Promise<Pick<ChangedUser, "sessionToken" | "session">> {
	if (replacing === null) {
		return {};
	}
	await tellAfterSessionCreate(environment.services.pluginRuntime.hooks, replacing.session);
	context.cookies.setSession(replacing.token);
	return { sessionToken: replacing.token, session: replacing.session };
}

//a taken target address must only be detected when the token is redeemed (E-606)
export async function requestChange(
	environment: FlowEnvironment,
	email: EmailConfig,
	context: RequestContext,
	userId: string,
	input: { readonly newEmail: string },
): Promise<void> {
	const address = mailableAddressOf(input.newEmail);
	await context.enforceAccountRateLimit(address);

	const user = await readAccountOfSession(environment, userId);
	const previousEmail = user.email ?? "";
	const { driver } = environment.services;
	const minted = await driver.transaction(async (transaction) => {
		const artefact = await mintArtefact(transaction, environment.services, {
			purpose: "email_change",
			subject: { userId: user.id },
			accountEmail: user.email,
			payload: { [CHANGED_ADDRESS]: address },
		});
		//the link is minted first as one_time_token precedes velve.user, and kept only while the asking session stands (E-3953)
		await refuseUnlessTheCallingSessionStandsUnderTheLock(
			environment.services,
			transaction,
			context.session,
		);
		return artefact;
	});
	await sendOrUndo(mailerOf(environment, email), minted, {
		kind: "email_change",
		to: address,
		userId: user.id,
		token: minted.token,
		expiresAt: minted.expiresAt,
		previousEmail,
	});
}

export async function redeemChange(
	environment: FlowEnvironment,
	context: RequestContext,
	input: { readonly token: string },
): Promise<ChangedUser> {
	const { driver, schema } = environment.services;
	const confirmingSession = await sessionOfCaller(environment, context);

	const redemption = await driver.transaction(async (transaction) => {
		const redeemed = await redeemOrRefuse(transaction, environment.services, {
			token: input.token,
			purpose: "email_change",
		});
		const account = await accountOrDisabledOfRedemption(environment, transaction, redeemed);
		//a token presented for a disabled account stays spent once it is enabled again (E-2880)
		if (account instanceof DisabledRedemption) {
			return account;
		}
		//the old address's links go before the account lock as one_time_token precedes velve.user (E-3278)
		const tokens = createOneTimeTokenRepository({ driver: transaction, schema });
		for (const purpose of ONE_TIME_TOKEN_PURPOSES) {
			await tokens.withdrawTokensOf({ actor: account.actor, purpose });
		}
		const newEmail = addressIn(redeemed.payload);
		//redeeming proves the new address and a collision must leave both changes undone
		const confirmed = await confirmAddress({
			transaction,
			schema,
			pluginRuntime: environment.services.pluginRuntime,
			sessions: environment.services.sessions,
			actor: account.actor,
			confirmingSession,
			newEmail,
			trustedProviders: trustedProvidersOf(environment),
			securityState: environment.services.securityState,
			spent: redeemed.spent,
			replacesTheConfirmingSession: {
				presentedToken: context.sessionToken,
				observed: observedIn(context),
			},
		});
		const change: CommittedChange = {
			userId: account.user.id,
			//the previous address is the one the confirmation read under the account lock (E-3712)
			previousEmail: confirmed.toRecord.read.email,
			newEmail,
		};
		return { change, confirmed };
	});
	if (redemption instanceof DisabledRedemption) {
		recordSealLater(environment.services.securityState, redemption.toRecord, "token_redemption");
		refuseADisabledAccount();
	}
	const { change, confirmed } = redemption;
	recordSealLater(environment.services.securityState, confirmed.toRecord, "token_redemption");
	await tellOfTheCommittedChange(environment, change);
	const replaced = await answerWithTheReplacingSession(environment, context, confirmed.replacing);

	return { user: await readUserOrRefuse(environment, driver, change.userId), ...replaced };
}

interface CommittedChange {
	readonly userId: string;
	readonly previousEmail: string | null;
	readonly newEmail: string;
}

//a refusing plugin must not keep the previous address from being told (E-3714)
async function tellOfTheCommittedChange(
	environment: FlowEnvironment,
	change: CommittedChange,
): Promise<void> {
	if (change.previousEmail === change.newEmail) {
		return;
	}
	const unsent = await noticeThePreviousAddress(environment, change).then(
		() => null,
		(failure: unknown) => ({ failure }),
	);
	try {
		await environment.services.pluginRuntime.hooks.afterEmailChange({ userId: change.userId });
	} catch (refusal) {
		//a refusing hook must not hide that the notice was not sent (E-3717)
		throw unsent === null ? refusal : new UnsentNoticeAndFailedHook(unsent.failure, refusal);
	}
	//a notice that could not be sent fails the answer and leaves the committed change standing (E-3713)
	if (unsent !== null) {
		throw unsent.failure;
	}
}

/** the address-change notice was not sent and afterEmailChange failed too, logged by the class and code of each (E-3718) */
class UnsentNoticeAndFailedHook extends AggregateError {
	constructor(unsent: unknown, refusal: unknown) {
		super([unsent, refusal], "the address change notice was not sent and afterEmailChange failed");
		this.name = "UnsentNoticeAndFailedHook";
	}
}

//whoever holds the old mailbox learns neither the new address nor a link (E-3711)
async function noticeThePreviousAddress(
	environment: FlowEnvironment,
	change: CommittedChange,
): Promise<void> {
	const email = environment.services.email;
	if (email === undefined || change.previousEmail === null) {
		return;
	}
	await sendNoticeOrSkip(mailerOf(environment, email), environment.services.log, {
		kind: "email_change_notice",
		to: change.previousEmail,
		userId: change.userId,
	});
}
