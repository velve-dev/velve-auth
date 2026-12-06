import { PasswordConfigurationError } from "./errors.js";
import {
	MAXIMUM_CONFIGURABLE_MEMORY_KIB,
	MAXIMUM_STORED_ARGON2_ITERATIONS,
	MAXIMUM_STORED_PARALLELISM,
} from "./limits.js";
import { isLegacyScheme, LEGACY_SCHEMES, type LegacyScheme } from "./scheme.js";

export interface Argon2idParameters {
	readonly memoryKiB: number;
	readonly iterations: number;
	readonly parallelism: number;
}

//the Argon2id parameters may only be raised above this floor (S-DEFAULT-6)
export const ARGON2ID_FLOOR: Argon2idParameters = {
	memoryKiB: 19456,
	iterations: 2,
	parallelism: 1,
};

//every hash the library writes must pass the ceilings verification holds it to (E-2619)
const ARGON2ID_CEILING: Argon2idParameters = {
	memoryKiB: MAXIMUM_CONFIGURABLE_MEMORY_KIB,
	iterations: MAXIMUM_STORED_ARGON2_ITERATIONS,
	parallelism: MAXIMUM_STORED_PARALLELISM,
};

export const ARGON2ID_SALT_BYTES = 16;
export const ARGON2ID_HASH_BYTES = 32;
export const ARGON2ID_VERSION = 0x13;

//length limits follow NIST SP 800-63B with no composition rules
export const MINIMUM_LENGTH_FLOOR = 8;

//a password that is the only factor is asked for 15 characters by NIST SP 800-63B (E-3985)
export const DEFAULT_MINIMUM_LENGTH = 15;
export const MAXIMUM_LENGTH_CEILING_IN_BYTES = 4096;

export const CONCURRENT_HASH_LIMIT_CEILING = 4;

export interface PasswordPolicy {
	readonly minimumLength: number;
	readonly maximumLengthInBytes: number;
}

export interface PasswordConfig {
	readonly argon2id?: Argon2idParameters;
	readonly acceptLegacy?: readonly LegacyScheme[];
	readonly minimumLength?: number;
	readonly maximumLengthInBytes?: number;
	readonly concurrentHashLimit?: number;
	/** runs on the NFKC form when a password is set or changed, never at sign-in */
	readonly validate?: (plaintext: string) => Promise<void>;
}

export interface ResolvedPasswordConfig extends PasswordPolicy {
	readonly argon2id: Argon2idParameters;
	readonly acceptLegacy: ReadonlySet<LegacyScheme>;
	readonly concurrentHashLimit: number;
	readonly validate?: (plaintext: string) => Promise<void>;
}

export function resolvePasswordConfig(config: PasswordConfig = {}): ResolvedPasswordConfig {
	const argon2id = config.argon2id ?? ARGON2ID_FLOOR;
	const minimumLength = config.minimumLength ?? DEFAULT_MINIMUM_LENGTH;
	const maximumLengthInBytes = config.maximumLengthInBytes ?? MAXIMUM_LENGTH_CEILING_IN_BYTES;
	const concurrentHashLimit = config.concurrentHashLimit ?? defaultConcurrentHashLimit();

	assertAtLeast(argon2id.memoryKiB, ARGON2ID_FLOOR.memoryKiB, "argon2id_memory_below_floor");
	assertAtLeast(argon2id.iterations, ARGON2ID_FLOOR.iterations, "argon2id_iterations_below_floor");
	assertAtLeast(
		argon2id.parallelism,
		ARGON2ID_FLOOR.parallelism,
		"argon2id_parallelism_below_floor",
	);
	assertAtMost(argon2id.memoryKiB, ARGON2ID_CEILING.memoryKiB, "argon2id_memory_above_ceiling");
	assertAtMost(
		argon2id.iterations,
		ARGON2ID_CEILING.iterations,
		"argon2id_iterations_above_ceiling",
	);
	assertAtMost(
		argon2id.parallelism,
		ARGON2ID_CEILING.parallelism,
		"argon2id_parallelism_above_ceiling",
	);
	assertAtLeast(minimumLength, MINIMUM_LENGTH_FLOOR, "minimum_length_below_floor");

	if (!Number.isInteger(maximumLengthInBytes)) {
		throw new PasswordConfigurationError("maximum_length_not_an_integer");
	}
	if (maximumLengthInBytes > MAXIMUM_LENGTH_CEILING_IN_BYTES) {
		throw new PasswordConfigurationError("maximum_length_above_ceiling");
	}
	if (maximumLengthInBytes < minimumLength) {
		throw new PasswordConfigurationError("maximum_length_below_minimum_length");
	}

	//the option may lower the semaphore bound of the library but never raise it (E-188)
	if (
		!Number.isInteger(concurrentHashLimit) ||
		concurrentHashLimit < 1 ||
		concurrentHashLimit > CONCURRENT_HASH_LIMIT_CEILING
	) {
		throw new PasswordConfigurationError("concurrent_hash_limit_out_of_range");
	}

	for (const scheme of config.acceptLegacy ?? LEGACY_SCHEMES) {
		if (!isLegacyScheme(scheme)) {
			throw new PasswordConfigurationError("legacy_scheme_unknown");
		}
	}

	return {
		argon2id,
		acceptLegacy: new Set(config.acceptLegacy ?? LEGACY_SCHEMES),
		minimumLength,
		maximumLengthInBytes,
		concurrentHashLimit,
		...(config.validate === undefined ? {} : { validate: config.validate }),
	};
}

//a runtime that reports no core count gets a limit of one and never the ceiling (E-183)
function defaultConcurrentHashLimit(): number {
	const reported = globalThis.navigator?.hardwareConcurrency;

	return typeof reported === "number" && reported >= 1
		? Math.min(CONCURRENT_HASH_LIMIT_CEILING, Math.floor(reported))
		: 1;
}

function assertAtLeast(
	value: number,
	floor: number,
	code: ConstructorParameters<typeof PasswordConfigurationError>[0],
): void {
	if (!Number.isInteger(value) || value < floor) {
		throw new PasswordConfigurationError(code);
	}
}

function assertAtMost(
	value: number,
	ceiling: number,
	code: ConstructorParameters<typeof PasswordConfigurationError>[0],
): void {
	if (value > ceiling) {
		throw new PasswordConfigurationError(code);
	}
}
