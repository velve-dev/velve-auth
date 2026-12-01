import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	createPendingAuthenticationService,
	type PendingToken,
	toPendingToken,
} from "../src/core/factor/pending/index.js";
import { DEFAULT_COOKIE_NAMES } from "../src/core/http/cookies.js";
import { type MountedAuth, mountAuth, TEST_ORIGIN, testKeyProvider } from "./auth-fixtures.js";
import { dropSchema } from "./db-fixtures.js";
import { mountWidest, signUpOn, type WidestMount } from "./widest-mount-fixtures.js";

const TOKEN_KEYS = testKeyProvider();

/**
 * S-CSRF-1 on the instance itself rather than on server methods rebuilt from the route table: every
 * leaf method the widest mount carries is called with a foreign origin, with `origin: null` and with
 * no origin at all. Which methods may skip the check is written out here — the methods only the
 * server calls, the methods without a rate limit and the two OAuth callbacks — never read from the
 * code, so a method the code wrongly leaves unchecked cannot exempt itself (E-2831).
 */

const FOREIGN_ORIGIN = "https://evil.example.com";

/** the methods whose caller is the server or that carry no rate limit, and the two callbacks */
const EXEMPT_FROM_THE_ORIGIN_CHECK: readonly string[] = [
	"maintenance.sweep",
	"oneTimeToken.resolve",
	"pending.resolve",
	"pending.resolveFromHeaders",
	"session.resolve",
	"signIn.oauth.callback",
	"signIn.oauth.callbackFormPost",
	"session.resolveFromHeaders",
	"user.delete",
	"user.disable",
	"user.disableRecovery",
	"user.enable",
	"user.enableRecovery",
	"user.findByEmail",
	"user.findById",
	"user.findByUsername",
	"user.limitAuthenticators",
	"user.liftAuthenticatorLimit",
];

/** the two callbacks T-CSRF-1 names as the whole of `originCheck: "exempt"` */
const CALLBACKS_EXEMPT_FROM_THE_ORIGIN_CHECK: readonly string[] = [
	"signIn.oauth.callback",
	"signIn.oauth.callbackFormPost",
];

/** the members of `AuthInternals`, which are not methods a caller reaches through a route */
const INTERNALS: readonly string[] = [
	"routes",
	"identityMode",
	"errorCodes",
	"maintenance",
	"weakenings",
	"migrate",
	"close",
];

/** the namespaces of `AuthSurface` */
const SURFACE: readonly string[] = [
	"signUp",
	"signIn",
	"signOut",
	"session",
	"user",
	"password",
	"factor",
	"identity",
	"pending",
	"email",
	"username",
	"oneTimeToken",
	"passkeyRecovery",
	"proofOfWork",
];

/** how many methods `AuthSurface` has in mode `username_email` */
const SURFACE_METHODS_IN_USERNAME_EMAIL = 66;

/** the instance's HTTP environment, which `toWebHandler` reads and is no namespace (E-2831) */
const ENVIRONMENT_NOT_A_NAMESPACE = "http";

type Leaf = readonly [path: string, method: (input: unknown) => Promise<unknown>];

function leavesUnder(node: unknown, prefix: string): readonly Leaf[] {
	if (typeof node === "function") {
		return [[prefix, node as Leaf[1]]];
	}
	if (typeof node !== "object" || node === null) {
		return [];
	}
	return Object.entries(node).flatMap(([key, child]) =>
		leavesUnder(child, prefix === "" ? key : `${prefix}.${key}`),
	);
}

async function codeOf(call: Promise<unknown>): Promise<string> {
	try {
		await call;
		return "answered";
	} catch (cause) {
		return (cause as { code?: string }).code ?? String(cause);
	}
}

let widest: WidestMount;
let sessionToken: string;
let surfaceLeaves: readonly Leaf[];
let exempt: ReadonlySet<string>;

beforeAll(async () => {
	//B counts the challenge method, which exists only with rateLimit.proofOfWork (E-3670)
	widest = await mountWidest("serversurface", {
		rateLimit: {
			perIpAddress: { capacity: 100_000, refillPerSecond: 100_000 },
			perAccount: { capacity: 100_000, refillPerSecond: 100_000 },
			proofOfWork: { difficulty: () => 0, signInFailuresBeforeProof: () => 100 },
		},
	});
	const account = await signUpOn(widest);
	sessionToken = account.sessionCookie.slice(DEFAULT_COOKIE_NAMES.session.length + 1);
	const internals = new Set(INTERNALS);
	surfaceLeaves = Object.entries(widest.auth)
		.filter(([name]) => !internals.has(name) && name !== ENVIRONMENT_NOT_A_NAMESPACE)
		.flatMap(([name, node]) => leavesUnder(node, name));
	exempt = new Set(EXEMPT_FROM_THE_ORIGIN_CHECK);
}, 120_000);

afterAll(async () => {
	await widest.close();
});

describe("every state-changing method on the instance checks the origin (S-CSRF-1, 3.11)", () => {
	it("walks every method of AuthSurface in username_email", () => {
		const declared = new Set(SURFACE);
		const outside = Object.keys(widest.auth).filter(
			(name) =>
				!declared.has(name) && !INTERNALS.includes(name) && name !== ENVIRONMENT_NOT_A_NAMESPACE,
		);

		expect(outside).toStrictEqual([]);
		expect(surfaceLeaves).toHaveLength(SURFACE_METHODS_IN_USERNAME_EMAIL);
	});

	it("never refuses either callback for its origin, as T-CSRF-1 exempts exactly those two", async () => {
		const callbacks = surfaceLeaves.filter(([path]) =>
			CALLBACKS_EXEMPT_FROM_THE_ORIGIN_CHECK.includes(path),
		);
		const codes = await Promise.all(
			callbacks.map(([, method]) =>
				codeOf(method({ ipAddress: "192.0.2.1", origin: FOREIGN_ORIGIN })),
			),
		);

		expect(callbacks).toHaveLength(2);
		expect(codes).not.toContain("origin_not_allowed");
	});

	it.each([
		["a foreign origin", { origin: FOREIGN_ORIGIN }],
		["origin null", { origin: null }],
		["no origin field", {}],
	])("refuses %s on every method not exempted above", async (_label, originFields) => {
		const checked = surfaceLeaves.filter(([path]) => !exempt.has(path));
		const answers = await Promise.all(
			checked.map(async ([path, method]) => {
				const code = await codeOf(
					method({
						...originFields,
						ipAddress: "192.0.2.1",
						sessionToken,
						pendingToken: "x".repeat(43),
					}),
				);
				return `${path} ${code}`;
			}),
		);

		expect(checked.length).toBeGreaterThan(40);
		expect(answers).toStrictEqual(checked.map(([path]) => `${path} origin_not_allowed`));
	});
});

describe("pending.cancel runs the route's pipeline on the direct call (3.11, E-531, E-2830)", () => {
	let mounted: MountedAuth;

	beforeAll(async () => {
		mounted = await mountAuth("pendingcancel", { keys: TOKEN_KEYS });
	});

	afterAll(async () => {
		await dropSchema(mounted.connection, mounted.schema);
		await mounted.connection.close();
	});

	async function rowsOfPendingState(): Promise<number> {
		const [row] = await mounted.connection.query<{ present: number }>(
			`SELECT count(*)::int AS present FROM ${mounted.schema}.pending_authentication`,
			[],
		);
		return row?.present ?? -1;
	}

	it("leaves the state standing when the origin is foreign and removes it when it is allowed", async () => {
		const [row] = await mounted.connection.query<{ id: string }>(
			`INSERT INTO ${mounted.schema}.user (email) VALUES ('cancel@example.com') RETURNING id`,
			[],
		);
		const begun = await createPendingFor(row?.id ?? "");

		await expect(
			mounted.auth.pending.cancel({
				ipAddress: "192.0.2.1",
				pendingToken: begun,
				origin: FOREIGN_ORIGIN,
			}),
		).rejects.toMatchObject({ code: "origin_not_allowed" });
		expect(await rowsOfPendingState()).toBe(1);

		await mounted.auth.pending.cancel({
			ipAddress: "192.0.2.1",
			pendingToken: begun,
			origin: TEST_ORIGIN,
		});
		expect(await rowsOfPendingState()).toBe(0);
	});

	it("counts the direct call against the address bucket the route declares", async () => {
		const outcomes: string[] = [];
		for (let call = 0; call < 40; call += 1) {
			outcomes.push(
				await codeOf(
					mounted.auth.pending.cancel({
						pendingToken: toPendingToken("x".repeat(43)),
						origin: TEST_ORIGIN,
						ipAddress: "203.0.113.9",
					}),
				),
			);
		}

		expect(outcomes[0]).toBe("answered");
		expect(outcomes.at(-1)).toBe("rate_limited");
	});

	async function createPendingFor(userId: string): Promise<PendingToken> {
		const service = createPendingAuthenticationService({
			keys: TOKEN_KEYS,
			driver: mounted.connection,
			schema: mounted.schema,
		});
		const begun = await service.begin({ userId, factorsCompleted: ["password"] });
		return begun.token;
	}
});
