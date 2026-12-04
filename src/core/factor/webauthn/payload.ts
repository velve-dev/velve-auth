import type {
	AuthenticationExtensionsClientOutputs,
	AuthenticationResponseJSON,
	AuthenticatorAssertionResponseJSON,
	AuthenticatorAttestationResponseJSON,
	AuthenticatorTransportFuture,
	RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { VelveError } from "../../http/error-map.js";
import {
	arrayOf,
	isRecord,
	number,
	object,
	oneOf,
	optional,
	string,
} from "../../http/validators.js";
import { codePointCount } from "../../identity/fold.js";

interface Validator<T> {
	parse(raw: unknown): T;
}

//every key must be declared so a new specification field fails the build (E-454)
type DeclaresEveryFieldOf<Shape> = Record<keyof Shape, unknown>;

//an inherited property is not a property the caller sent (E-456)
function declaredFieldsOnly(raw: unknown, fields: readonly string[]): unknown {
	if (!isRecord(raw)) {
		return raw;
	}
	const declared: Record<string, unknown> = {};
	for (const field of fields) {
		if (Object.hasOwn(raw, field)) {
			declared[field] = raw[field];
		}
	}
	return declared;
}

//what leaves this module must not inherit anything either (E-481)
function withoutInheritance<T extends object>(value: T): T {
	Object.setPrototypeOf(value, null);
	return value;
}

//unknown fields the browser adds are ignored, not answered with invalid input (E-455)
function openObject<Shape extends Record<string, Validator<unknown>>>(shape: Shape) {
	const strict = object(shape);
	return {
		parse: (raw: unknown) =>
			withoutInheritance(strict.parse(declaredFieldsOnly(raw, strict.fields))),
	};
}

//a transport missing here or unknown to the verifier fails the build
const IS_A_KNOWN_TRANSPORT: Readonly<Record<AuthenticatorTransportFuture, true>> = {
	ble: true,
	cable: true,
	hybrid: true,
	internal: true,
	nfc: true,
	"smart-card": true,
	usb: true,
};

export function isKnownTransport(value: string): value is AuthenticatorTransportFuture {
	return Object.hasOwn(IS_A_KNOWN_TRANSPORT, value);
}

const attestationResponseShape = {
	clientDataJSON: string(),
	attestationObject: string(),
	authenticatorData: optional(string()),
	transports: optional(arrayOf(string())),
	publicKeyAlgorithm: optional(number()),
	publicKey: optional(string()),
} satisfies DeclaresEveryFieldOf<AuthenticatorAttestationResponseJSON>;

const assertionResponseShape = {
	clientDataJSON: string(),
	authenticatorData: string(),
	signature: string(),
	userHandle: optional(string()),
} satisfies DeclaresEveryFieldOf<AuthenticatorAssertionResponseJSON>;

//extension output is unsigned and passes through as sent, since credProps is judged where it is read (E-3812)
const reportedAsSent: Validator<unknown> = { parse: (raw) => raw };

function extensionResultsAsSent(results: unknown): AuthenticationExtensionsClientOutputs {
	return results as AuthenticationExtensionsClientOutputs;
}

const registrationShape = {
	id: string(),
	rawId: string(),
	response: openObject(attestationResponseShape),
	authenticatorAttachment: optional(string()),
	clientExtensionResults: reportedAsSent,
	type: oneOf("public-key"),
} satisfies DeclaresEveryFieldOf<RegistrationResponseJSON>;

const authenticationShape = {
	id: string(),
	rawId: string(),
	response: openObject(assertionResponseShape),
	authenticatorAttachment: optional(string()),
	clientExtensionResults: reportedAsSent,
	type: oneOf("public-key"),
} satisfies DeclaresEveryFieldOf<AuthenticationResponseJSON>;

const registrationValidator = openObject(registrationShape);
const authenticationValidator = openObject(authenticationShape);

//transport hints decide nothing so an unknown value is dropped, not rejected (E-453)
export function registrationResponse(): Validator<RegistrationResponseJSON> {
	return {
		parse: (raw) => {
			const parsed = registrationValidator.parse(raw);
			const { transports, ...rest } = parsed.response;
			const known = transports?.filter(isKnownTransport);
			return withoutInheritance({
				id: parsed.id,
				rawId: parsed.rawId,
				clientExtensionResults: extensionResultsAsSent(parsed.clientExtensionResults),
				type: parsed.type,
				response: withoutInheritance(known === undefined ? rest : { ...rest, transports: known }),
			});
		},
	};
}

export function authenticationResponse(): Validator<AuthenticationResponseJSON> {
	return {
		parse: (raw) => {
			const parsed = authenticationValidator.parse(raw);
			return withoutInheritance({
				id: parsed.id,
				rawId: parsed.rawId,
				clientExtensionResults: extensionResultsAsSent(parsed.clientExtensionResults),
				type: parsed.type,
				response: withoutInheritance(parsed.response),
			});
		},
	};
}

//authenticators keep at least 64 characters of a name, and a label is stored and listed back (E-3964)
const MAXIMUM_LABEL_CHARACTERS = 64;
//a label is shown in a list, so nothing in it reorders, hides or breaks the text around it (E-3964)
const INVISIBLE_OR_BREAKING = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

const VISIBLE = /[\p{L}\p{N}\p{P}\p{S}]/u;

function isAcceptableLabel(label: string): boolean {
	const characters = codePointCount(label);
	return (
		characters <= MAXIMUM_LABEL_CHARACTERS &&
		!INVISIBLE_OR_BREAKING.test(label) &&
		VISIBLE.test(label)
	);
}

/** a passkey's name: one to 64 characters, at least one of them visible and none a control, format or line-breaking one */
export function passkeyLabel(): Validator<string> {
	const text = string();
	return {
		parse: (raw) => {
			const label = text.parse(raw);
			if (!isAcceptableLabel(label)) {
				throw new VelveError("invalid_input");
			}
			return label;
		},
	};
}
