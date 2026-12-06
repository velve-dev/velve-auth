import type { UsernameRules } from "./configuration.js";
import { caseFolded, codePointCount } from "./fold.js";

export type Normalisation<Value, Rejection> =
	| { readonly accepted: true; readonly value: Value }
	| { readonly accepted: false; readonly rejection: Rejection };

export type EmailRejection = "malformed" | "too_long";

export type UsernameRejection = "invalid_characters" | "too_short" | "too_long" | "reserved";

export interface NormalisedUsername {
	readonly username: string;
	readonly usernameKey: string;
}

//an email path is capped at 256 octets by RFC 5321 including the angle brackets
const MAXIMUM_EMAIL_BYTES = 254;

const INVISIBLE_OR_SEPARATING = /[\p{Cc}\p{Cf}\p{Zs}\p{Zl}\p{Zp}]/u;

//a mailer reads these as the syntax of an address list, so one address never holds them (E-3961)
const ADDRESS_LIST_SYNTAX = /[(),:;<>[\\\]"]/;

//a sendmail-style transport reads a leading hyphen as an option and a pipe as a command (E-3981)
const TRANSPORT_SYNTAX = /^-|\|/;

function accept<Value>(value: Value): Normalisation<Value, never> {
	return { accepted: true, value };
}

function reject<Rejection>(rejection: Rejection): Normalisation<never, Rejection> {
	return { accepted: false, rejection };
}

function isStructurallyAnAddress(candidate: string): boolean {
	const separator = candidate.indexOf("@");
	return (
		separator > 0 &&
		separator === candidate.lastIndexOf("@") &&
		separator < candidate.length - 1 &&
		!INVISIBLE_OR_SEPARATING.test(candidate)
	);
}

//2.x stored addresses holding list syntax, so a lookup still finds them by the 2.x rules (E-3961)
export function normaliseEmailForLookup(candidate: string): Normalisation<string, EmailRejection> {
	const normalised = caseFolded(candidate.trim().normalize("NFKC"));
	if (!isStructurallyAnAddress(normalised)) {
		return reject("malformed");
	}
	if (new TextEncoder().encode(normalised).length > MAXIMUM_EMAIL_BYTES) {
		return reject("too_long");
	}
	return accept(normalised);
}

export function normaliseEmail(candidate: string): Normalisation<string, EmailRejection> {
	const normalised = normaliseEmailForLookup(candidate);
	if (
		normalised.accepted &&
		(ADDRESS_LIST_SYNTAX.test(normalised.value) || TRANSPORT_SYNTAX.test(normalised.value))
	) {
		return reject("malformed");
	}
	return normalised;
}

export function normaliseUsername(
	candidate: string,
	rules: UsernameRules,
): Normalisation<NormalisedUsername, UsernameRejection> {
	const username = candidate.trim().normalize("NFKC");
	//the length is settled before the caller's own pattern runs on the input (E-206)
	if (codePointCount(username) > rules.maximumLength) {
		return reject("too_long");
	}
	const usernameKey = caseFolded(username);
	//the comparison form is judged so case alone never decides acceptance (E-191)
	if (!rules.allowedCharacters.test(usernameKey)) {
		return reject("invalid_characters");
	}
	const length = codePointCount(usernameKey);
	if (length > rules.maximumLength) {
		return reject("too_long");
	}
	if (length < rules.minimumLength) {
		return reject("too_short");
	}
	if (rules.reservedNames.includes(usernameKey)) {
		return reject("reserved");
	}
	return accept({ username, usernameKey });
}
