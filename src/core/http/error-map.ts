export type VelveErrorCode =
	| "invalid_input"
	| "origin_not_allowed"
	| "rate_limited"
	| "invalid_credentials"
	| "account_disabled"
	| "session_required"
	| "freshness_required"
	| "invalid_token"
	| "invalid_factor_code"
	| "invalid_recovery_code"
	| "invalid_pending_authentication"
	| "too_many_factor_attempts"
	| "password_unacceptable"
	| "username_taken"
	| "username_invalid"
	| "factor_not_enrolled"
	| "factor_already_enrolled"
	| "last_sign_in_method"
	| "address_not_confirmed"
	| "address_not_mailable"
	| "identity_already_linked"
	| "identity_link_required"
	| "provider_not_configured"
	| "oauth_flow_invalid"
	| "oauth_provider_error"
	| "webauthn_challenge_invalid"
	| "webauthn_credential_rejected"
	| "webauthn_credential_not_discoverable"
	| "authenticator_not_allowed"
	| "passkey_limit_reached"
	| "identity_limit_reached"
	| "recovery_disabled"
	| "passkey_recovery_failed"
	| "proof_of_work_required"
	| "ip_address_required"
	| "request_too_large"
	| "internal_error";

const HTTP_STATUS_BY_ERROR_CODE: Readonly<Record<VelveErrorCode, number>> = {
	invalid_input: 400,
	origin_not_allowed: 403,
	rate_limited: 429,
	invalid_credentials: 401,
	account_disabled: 403,
	session_required: 401,
	freshness_required: 403,
	invalid_token: 400,
	invalid_factor_code: 401,
	invalid_recovery_code: 401,
	invalid_pending_authentication: 401,
	too_many_factor_attempts: 429,
	password_unacceptable: 400,
	username_taken: 409,
	username_invalid: 400,
	factor_not_enrolled: 409,
	factor_already_enrolled: 409,
	last_sign_in_method: 409,
	address_not_confirmed: 409,
	address_not_mailable: 409,
	identity_already_linked: 409,
	identity_link_required: 409,
	provider_not_configured: 400,
	oauth_flow_invalid: 400,
	oauth_provider_error: 502,
	webauthn_challenge_invalid: 400,
	webauthn_credential_rejected: 401,
	webauthn_credential_not_discoverable: 400,
	authenticator_not_allowed: 403,
	passkey_limit_reached: 409,
	identity_limit_reached: 409,
	recovery_disabled: 409,
	passkey_recovery_failed: 400,
	proof_of_work_required: 400,
	ip_address_required: 500,
	request_too_large: 413,
	internal_error: 500,
};

const MESSAGE_BY_ERROR_CODE: Readonly<Record<VelveErrorCode, string>> = {
	invalid_input: "The request input is not valid.",
	origin_not_allowed: "The request origin is not allowed.",
	rate_limited: "Too many requests.",
	invalid_credentials: "The credentials are not valid.",
	account_disabled: "The account is disabled.",
	session_required: "A valid session is required.",
	freshness_required: "A recent sign-in is required.",
	invalid_token: "The token is not valid.",
	invalid_factor_code: "The code is not valid.",
	invalid_recovery_code: "The recovery code is not valid.",
	invalid_pending_authentication: "The pending authentication is not valid.",
	too_many_factor_attempts: "Too many attempts for this pending authentication.",
	password_unacceptable: "The password does not meet the length requirements.",
	username_taken: "The username is taken.",
	username_invalid: "The username is not valid.",
	factor_not_enrolled: "The factor is not enrolled.",
	factor_already_enrolled: "The factor is already enrolled.",
	last_sign_in_method: "The last remaining sign-in method cannot be removed.",
	address_not_confirmed: "Confirm the account's email address first.",
	address_not_mailable: "The account's email address cannot be mailed; change it first.",
	identity_already_linked: "This provider identity is already linked to an account.",
	identity_link_required:
		"An account already uses this address; sign in to it and link the provider from there.",
	provider_not_configured: "The provider is not configured.",
	oauth_flow_invalid: "The authorization flow is not valid.",
	oauth_provider_error: "The provider did not answer correctly.",
	webauthn_challenge_invalid: "The challenge is not valid.",
	webauthn_credential_rejected: "The credential was rejected.",
	webauthn_credential_not_discoverable:
		"The authenticator did not report a discoverable credential.",
	authenticator_not_allowed: "The authenticator is not one this account may register.",
	passkey_limit_reached: "The account already holds as many passkeys as it may.",
	identity_limit_reached: "The account already holds as many linked identities as it may.",
	recovery_disabled: "Recovery is turned off for this account.",
	passkey_recovery_failed: "The recovery could not be continued.",
	proof_of_work_required: "A solved proof of work is required.",
	ip_address_required: "A server call to this route needs the client's ipAddress.",
	request_too_large: "The request body is too large.",
	internal_error: "The request could not be completed.",
};

/** an error code a plugin contributes, which begins with that plugin's id */
export type PluginErrorCode = `${string}.${string}`;
export type AnyErrorCode = VelveErrorCode | PluginErrorCode;

export interface PluginErrorDefinition {
	readonly httpStatus: number;
	readonly message: string;
}

const PLUGIN_ERRORS = new Map<PluginErrorCode, PluginErrorDefinition>();
const PLUGIN_ERROR_STATUS_FLOOR = 400;
const PLUGIN_ERROR_STATUS_CEILING = 599;

//in walks the prototype and would read toString as a core code (E-663)
function isPluginErrorCode(code: AnyErrorCode): code is PluginErrorCode {
	return !Object.hasOwn(MESSAGE_BY_ERROR_CODE, code);
}

/** registers a plugin's error codes, refusing a code already registered with another answer */
export function registerPluginErrorCodes(
	definitions: Readonly<Record<PluginErrorCode, PluginErrorDefinition>>,
): void {
	const entries = Object.entries(definitions) as [PluginErrorCode, PluginErrorDefinition][];
	for (const [code, definition] of entries) {
		if (!isPluginErrorCode(code)) {
			throw new TypeError(`${code} is a core error code and cannot be redefined`);
		}
		if (
			definition.httpStatus < PLUGIN_ERROR_STATUS_FLOOR ||
			definition.httpStatus > PLUGIN_ERROR_STATUS_CEILING
		) {
			throw new TypeError(`${code} must answer with a 4xx or 5xx status`);
		}
		const registered = PLUGIN_ERRORS.get(code);
		if (
			registered !== undefined &&
			(registered.httpStatus !== definition.httpStatus || registered.message !== definition.message)
		) {
			throw new TypeError(`${code} is already registered with a different answer`);
		}
	}
	for (const [code, definition] of entries) {
		PLUGIN_ERRORS.set(code, definition);
	}
}

//an explicit registration must win over a bare plugin declaration in either order (E-646)
const DECLARED_PLUGIN_ERROR: PluginErrorDefinition = {
	httpStatus: 400,
	message: "The request was refused.",
};

const DECLARED_PLUGIN_CODES = new Set<PluginErrorCode>();

export function registerDeclaredPluginErrorCodes(codes: readonly PluginErrorCode[]): void {
	for (const code of codes) {
		DECLARED_PLUGIN_CODES.add(code);
	}
}

//a public reset would let one caller erase another's codes in the process-wide registry
export function forgetPluginErrorCodes(): void {
	PLUGIN_ERRORS.clear();
	DECLARED_PLUGIN_CODES.clear();
}

function isKnownPluginErrorCode(code: PluginErrorCode): boolean {
	return PLUGIN_ERRORS.has(code) || DECLARED_PLUGIN_CODES.has(code);
}

const UNREGISTERED: PluginErrorDefinition = {
	httpStatus: HTTP_STATUS_BY_ERROR_CODE.internal_error,
	message: MESSAGE_BY_ERROR_CODE.internal_error,
};

/** answers any error code, a core one from the core tables and a plugin one from the registry */
export function resolveErrorCode(code: AnyErrorCode): PluginErrorDefinition {
	if (!isPluginErrorCode(code)) {
		return {
			httpStatus: HTTP_STATUS_BY_ERROR_CODE[code],
			message: MESSAGE_BY_ERROR_CODE[code],
		};
	}
	if (DECLARED_PLUGIN_CODES.has(code)) {
		return PLUGIN_ERRORS.get(code) ?? DECLARED_PLUGIN_ERROR;
	}
	return PLUGIN_ERRORS.get(code) ?? UNREGISTERED;
}

//the codes are listed only here so a second copy cannot fall out of step
export const VELVE_ERROR_CODES: readonly VelveErrorCode[] = Object.keys(
	MESSAGE_BY_ERROR_CODE,
) as VelveErrorCode[];

export class VelveError extends Error {
	readonly code: AnyErrorCode;
	readonly httpStatus: number;
	readonly retryAfterSeconds?: number;

	constructor(code: AnyErrorCode, options?: { readonly retryAfterSeconds: number }) {
		const resolved = resolveErrorCode(code);
		super(resolved.message);
		this.name = "VelveError";
		this.code = code;
		this.httpStatus = resolved.httpStatus;
		if (options !== undefined) {
			this.retryAfterSeconds = options.retryAfterSeconds;
		}
	}
}

export type ConcealedReason =
	| "user_not_found"
	| "password_mismatch"
	| "no_password_credential"
	| "legacy_scheme_rejected"
	| "user_disabled_on_sign_in"
	| "cookie_absent"
	| "session_not_found"
	| "session_idle_expired"
	| "session_absolute_expired"
	| "token_not_found"
	| "token_expired"
	| "token_consumed"
	| "token_purpose_mismatch"
	| "email_taken_on_change"
	| "user_disabled_on_token_redemption"
	| "recovery_disabled_on_token_redemption"
	| "totp_code_wrong"
	| "totp_step_replayed"
	| "totp_not_confirmed"
	| "recovery_code_not_found"
	| "recovery_codes_exhausted"
	| "recovery_codes_never_generated"
	| "pending_not_found"
	| "pending_expired"
	| "pending_consumed"
	| "pending_cookie_absent"
	| "recovery_disabled_on_pending_reset"
	| "state_not_found"
	| "state_expired"
	| "pkce_mismatch"
	| "nonce_mismatch"
	| "issuer_mismatch"
	| "id_token_signature_invalid"
	| "user_disabled_on_oauth_flow"
	| "link_session_gone"
	| "challenge_not_found"
	| "challenge_expired"
	| "challenge_purpose_mismatch"
	| "credential_unknown"
	| "signature_invalid"
	| "rp_id_mismatch"
	| "origin_mismatch"
	| "user_not_verified"
	| "backup_eligibility_changed"
	| "credential_not_discoverable"
	| "authenticator_not_allowed"
	| "authenticator_not_allowed_on_assertion"
	| "attestation_unreadable"
	| "user_disabled_on_webauthn_assertion"
	| "session_issue_missed_on_password_sign_in"
	| "session_issue_missed_on_passkey_sign_in"
	| "session_issue_missed_on_totp_second_factor"
	| "session_issue_missed_on_passkey_second_factor"
	| "session_issue_missed_on_recovery_second_factor"
	| "session_issue_missed_on_sign_up"
	| "session_issue_missed_on_password_set"
	| "session_issue_missed_on_password_change"
	| "session_issue_missed_on_factor_change"
	| "session_issue_missed_on_token_redemption"
	| "session_issue_missed_on_oauth_flow"
	| "broken_state_on_password_sign_in"
	| "broken_state_on_passkey_sign_in"
	| "broken_state_on_oauth_sign_in"
	| "broken_state_on_token_redemption"
	| "broken_state_on_totp_second_factor"
	| "broken_state_on_passkey_second_factor"
	| "broken_state_on_recovery_second_factor"
	| "broken_state_on_session_resolve"
	| "broken_state_on_change"
	| "passkey_recovery_link_refused"
	| "passkey_recovery_code_refused"
	| "passkey_recovery_refused_for_account"
	| "passkey_recovery_registration_refused"
	| "passkey_recovery_refused"
	| "broken_state_on_passkey_recovery"
	| "proof_of_work_missing"
	| "proof_of_work_malformed"
	| "proof_of_work_forged"
	| "proof_of_work_unsolved"
	| "proof_of_work_expired"
	| "proof_of_work_spent";

const VISIBLE_CODE_BY_CONCEALED_REASON: Readonly<Record<ConcealedReason, VelveErrorCode>> = {
	user_not_found: "invalid_credentials",
	password_mismatch: "invalid_credentials",
	no_password_credential: "invalid_credentials",
	legacy_scheme_rejected: "invalid_credentials",
	user_disabled_on_sign_in: "invalid_credentials",
	cookie_absent: "session_required",
	session_not_found: "session_required",
	session_idle_expired: "session_required",
	session_absolute_expired: "session_required",
	token_not_found: "invalid_token",
	token_expired: "invalid_token",
	token_consumed: "invalid_token",
	token_purpose_mismatch: "invalid_token",
	email_taken_on_change: "invalid_token",
	user_disabled_on_token_redemption: "invalid_token",
	recovery_disabled_on_token_redemption: "invalid_token",
	totp_code_wrong: "invalid_factor_code",
	totp_step_replayed: "invalid_factor_code",
	totp_not_confirmed: "invalid_factor_code",
	recovery_code_not_found: "invalid_recovery_code",
	recovery_codes_exhausted: "invalid_recovery_code",
	recovery_codes_never_generated: "invalid_recovery_code",
	pending_not_found: "invalid_pending_authentication",
	pending_expired: "invalid_pending_authentication",
	pending_consumed: "invalid_pending_authentication",
	pending_cookie_absent: "invalid_pending_authentication",
	recovery_disabled_on_pending_reset: "invalid_pending_authentication",
	state_not_found: "oauth_flow_invalid",
	state_expired: "oauth_flow_invalid",
	pkce_mismatch: "oauth_flow_invalid",
	nonce_mismatch: "oauth_flow_invalid",
	issuer_mismatch: "oauth_flow_invalid",
	id_token_signature_invalid: "oauth_flow_invalid",
	user_disabled_on_oauth_flow: "oauth_flow_invalid",
	link_session_gone: "oauth_flow_invalid",
	challenge_not_found: "webauthn_challenge_invalid",
	challenge_expired: "webauthn_challenge_invalid",
	challenge_purpose_mismatch: "webauthn_challenge_invalid",
	credential_unknown: "webauthn_credential_rejected",
	signature_invalid: "webauthn_credential_rejected",
	rp_id_mismatch: "webauthn_credential_rejected",
	origin_mismatch: "webauthn_credential_rejected",
	user_not_verified: "webauthn_credential_rejected",
	backup_eligibility_changed: "webauthn_credential_rejected",
	//a registration in a session names its own refusal as nothing about another account is learned (E-3813)
	credential_not_discoverable: "webauthn_credential_not_discoverable",
	//a registration in a session names its own refusal as the list is the caller's own account's (E-3848)
	authenticator_not_allowed: "authenticator_not_allowed",
	//a passkey outside the list fails as an unknown one does and the list is no oracle (S-INTEG-13)
	authenticator_not_allowed_on_assertion: "webauthn_credential_rejected",
	//an attestation unreadable before verification answers as one the verifier rejected (E-3854)
	attestation_unreadable: "webauthn_credential_rejected",
	user_disabled_on_webauthn_assertion: "webauthn_credential_rejected",
	//a session issue that wrote no row answers as the ordinary failure of the path it completes (S-INTEG-5)
	session_issue_missed_on_password_sign_in: "invalid_credentials",
	session_issue_missed_on_passkey_sign_in: "webauthn_credential_rejected",
	session_issue_missed_on_totp_second_factor: "invalid_factor_code",
	session_issue_missed_on_passkey_second_factor: "webauthn_credential_rejected",
	session_issue_missed_on_recovery_second_factor: "invalid_recovery_code",
	session_issue_missed_on_sign_up: "invalid_input",
	session_issue_missed_on_password_set: "factor_already_enrolled",
	session_issue_missed_on_password_change: "invalid_credentials",
	session_issue_missed_on_factor_change: "session_required",
	session_issue_missed_on_token_redemption: "invalid_token",
	session_issue_missed_on_oauth_flow: "oauth_flow_invalid",
	//a broken security state answers as the ordinary failure of the path that met it (S-INTEG-5)
	broken_state_on_password_sign_in: "invalid_credentials",
	broken_state_on_passkey_sign_in: "webauthn_credential_rejected",
	broken_state_on_oauth_sign_in: "oauth_flow_invalid",
	broken_state_on_token_redemption: "invalid_token",
	broken_state_on_totp_second_factor: "invalid_factor_code",
	broken_state_on_passkey_second_factor: "webauthn_credential_rejected",
	broken_state_on_recovery_second_factor: "invalid_recovery_code",
	broken_state_on_session_resolve: "session_required",
	broken_state_on_change: "session_required",
	//every failing step after the request answers alike so none tells which factor was wrong (S-ENUM-10)
	passkey_recovery_link_refused: "passkey_recovery_failed",
	passkey_recovery_code_refused: "passkey_recovery_failed",
	passkey_recovery_refused_for_account: "passkey_recovery_failed",
	passkey_recovery_registration_refused: "passkey_recovery_failed",
	passkey_recovery_refused: "passkey_recovery_failed",
	broken_state_on_passkey_recovery: "passkey_recovery_failed",
	//a missing proof answers like a forged or reused one so the caller learns only that one is required (S-RATE-9)
	proof_of_work_missing: "proof_of_work_required",
	proof_of_work_malformed: "proof_of_work_required",
	proof_of_work_forged: "proof_of_work_required",
	proof_of_work_unsolved: "proof_of_work_required",
	proof_of_work_expired: "proof_of_work_required",
	proof_of_work_spent: "proof_of_work_required",
};

export class ConcealedError extends Error {
	readonly reason: ConcealedReason;

	constructor(reason: ConcealedReason) {
		super(reason);
		this.name = "ConcealedError";
		this.reason = reason;
	}
}

const LINK_REFUSALS: ReadonlySet<ConcealedReason> = new Set([
	"token_not_found",
	"token_expired",
	"token_consumed",
	"token_purpose_mismatch",
]);

const REGISTRATION_REFUSALS: ReadonlySet<ConcealedReason> = new Set([
	"challenge_not_found",
	"challenge_expired",
	"challenge_purpose_mismatch",
	"credential_unknown",
	"signature_invalid",
	"rp_id_mismatch",
	"origin_mismatch",
	"user_not_verified",
	"credential_not_discoverable",
	"authenticator_not_allowed",
	"attestation_unreadable",
]);

const RECOVERY_REFUSALS: ReadonlySet<ConcealedReason> = new Set([
	"passkey_recovery_link_refused",
	"passkey_recovery_code_refused",
	"passkey_recovery_refused_for_account",
	"passkey_recovery_registration_refused",
	"passkey_recovery_refused",
	"broken_state_on_passkey_recovery",
]);

function recoveryRefusalOf(reason: ConcealedReason): ConcealedReason {
	if (RECOVERY_REFUSALS.has(reason)) {
		return reason;
	}
	if (LINK_REFUSALS.has(reason)) {
		return "passkey_recovery_link_refused";
	}
	if (REGISTRATION_REFUSALS.has(reason)) {
		return "passkey_recovery_registration_refused";
	}
	return reason === "recovery_code_not_found"
		? "passkey_recovery_code_refused"
		: "passkey_recovery_refused";
}

/** a step of a recovery after its request fails as one, and only the logged reason still says which factor failed */
export function asAFailedRecoveryStep(cause: unknown): unknown {
	return cause instanceof ConcealedError
		? new ConcealedError(recoveryRefusalOf(cause.reason))
		: cause;
}

/** what the log learns of an unhandled error: its name and its own code, never its message */
interface UnhandledDiagnostic {
	readonly errorClass: string;
	readonly errorCode?: string;
	/** the `at` lines of the stack, without the header that holds the message */
	readonly stackFrames?: readonly string[];
	/** the same for each error an AggregateError gathers */
	readonly errors?: readonly UnhandledDiagnostic[];
}

interface VisibleFailure {
	readonly error: VelveError;
	readonly loggedReason: string;
	readonly diagnostic?: UnhandledDiagnostic;
}

//a message or a stack can quote the caller, so only a name that reads as a class or a code is logged (E-3966)
const PLAIN_NAME = /^[A-Za-z0-9_.]{1,64}$/;

const FRAME = /^\s+at \S/;

function errorClassOf(cause: unknown): string {
	if (!(cause instanceof Error)) {
		return typeof cause;
	}
	return PLAIN_NAME.test(cause.name) ? cause.name : "unnamed";
}

function errorCodeOf(cause: unknown): string | null {
	if (typeof cause !== "object" || cause === null || !("code" in cause)) {
		return null;
	}
	return typeof cause.code === "string" && PLAIN_NAME.test(cause.code) ? cause.code : null;
}

function namesOf(cause: unknown): UnhandledDiagnostic {
	const errorClass = errorClassOf(cause);
	const errorCode = errorCodeOf(cause);
	return errorCode === null ? { errorClass } : { errorClass, errorCode };
}

//the frames are kept only past a header that is the name and the message itself, so no line of the message is read as a frame (E-3966)
function stackFramesOf(cause: Error): readonly string[] | null {
	const stack = typeof cause.stack === "string" ? cause.stack : "";
	const message = String(cause.message);
	const header = message === "" ? String(cause.name) : `${String(cause.name)}: ${message}`;
	if (!stack.startsWith(`${header}\n`)) {
		return null;
	}
	const frames = stack
		.slice(header.length)
		.split("\n")
		.filter((line) => FRAME.test(line))
		.map((line) => line.trim());
	return frames.length === 0 ? null : frames;
}

function diagnosticOf(cause: unknown): UnhandledDiagnostic {
	const names =
		cause instanceof AggregateError
			? { ...namesOf(cause), errors: cause.errors.map(namesOf) }
			: namesOf(cause);
	const stackFrames = cause instanceof Error ? stackFramesOf(cause) : null;
	return stackFrames === null ? names : { ...names, stackFrames };
}

export function toVisibleFailure(cause: unknown): VisibleFailure {
	if (cause instanceof ConcealedError) {
		return {
			error: new VelveError(VISIBLE_CODE_BY_CONCEALED_REASON[cause.reason]),
			loggedReason: cause.reason,
		};
	}
	if (cause instanceof VelveError) {
		return { error: cause, loggedReason: cause.code };
	}
	return {
		error: new VelveError("internal_error"),
		loggedReason: "unhandled_exception",
		diagnostic: diagnosticOf(cause),
	};
}

interface ErrorBody {
	readonly error: {
		readonly code: AnyErrorCode;
		readonly message: string;
		readonly retryAfterSeconds?: number;
	};
}

const RETRY_AFTER_LIMIT_IN_SECONDS = 86_400;

//a wait the caller cannot act on must reach neither the body nor the Retry-After header
export function writableWaitInSeconds(retryAfterSeconds: number | undefined): number | null {
	if (retryAfterSeconds === undefined) {
		return null;
	}
	const seconds = Math.ceil(retryAfterSeconds);
	return Number.isInteger(seconds) && seconds >= 0 && seconds <= RETRY_AFTER_LIMIT_IN_SECONDS
		? seconds
		: null;
}

//an undeclared namespaced code is in no published interface and must not reach the body (E-647)
function visibleCodeOf(code: AnyErrorCode): AnyErrorCode {
	return !isPluginErrorCode(code) || isKnownPluginErrorCode(code) ? code : "internal_error";
}

export function toErrorBody(error: VelveError): ErrorBody {
	const code = visibleCodeOf(error.code);
	const { message } = resolveErrorCode(code);
	const wait = writableWaitInSeconds(error.retryAfterSeconds);
	if (wait === null) {
		return { error: { code, message } };
	}
	return { error: { code, message, retryAfterSeconds: wait } };
}
