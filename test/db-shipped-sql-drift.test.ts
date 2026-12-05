import { existsSync, readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type Migration, migrationChecksum } from "../src/core/db/migration.js";
import type { IdentityMode } from "../src/core/db/migrations/identity-mode.js";
import { coreMigrations } from "../src/core/db/migrations/index.js";

//the expected files come from the registry, so a migration without its printed file cannot pass unnoticed
const migrationsDirectory = new URL("../migrations/", import.meta.url);

//the record is exhaustive over the identity modes, so a new mode cannot be left out of the plans read here
const EVERY_IDENTITY_MODE = Object.keys({
	email: true,
	username: true,
	username_email: true,
} satisfies Record<IdentityMode, true>) as IdentityMode[];

function shippedFiles(): string[] {
	return readdirSync(migrationsDirectory)
		.filter((name) => name.endsWith(".sql"))
		.sort();
}

function shippedFile(name: string): string {
	return readFileSync(new URL(name, migrationsDirectory), "utf8");
}

function fileNameOf(migration: Migration): string {
	return `${String(migration.version).padStart(4, "0")}_${migration.name}.sql`;
}

/** every migration of every identity mode's plan, by the name of the file that prints it */
function registeredMigrations(): ReadonlyMap<string, Migration> {
	const byFile = new Map<string, Migration>();
	for (const mode of EVERY_IDENTITY_MODE) {
		for (const migration of coreMigrations(mode)) {
			const name = fileNameOf(migration);
			const seen = byFile.get(name);
			if (seen !== undefined && seen.sql !== migration.sql) {
				throw new Error(`two plans carry ${name} with different SQL`);
			}
			byFile.set(name, migration);
		}
	}
	return byFile;
}

describe("the SQL the operator reads and the SQL the runner executes", () => {
	it("reads at least the plan of every identity mode out of the registry", () => {
		const names = [...registeredMigrations().keys()];

		expect(names).toContain("0001_initial_schema.sql");
		expect(names.filter((name) => name.startsWith("0002_"))).toHaveLength(
			EVERY_IDENTITY_MODE.length,
		);
	});

	it("has exactly one file on disk per registered migration, and no other", () => {
		expect(shippedFiles()).toStrictEqual([...registeredMigrations().keys()].sort());
	});

	it("has a byte-identical file on disk for every registered migration", () => {
		const differing = [...registeredMigrations()]
			.filter(([name, migration]) => {
				const path = new URL(name, migrationsDirectory);
				return !existsSync(path) || readFileSync(path, "utf8") !== migration.sql;
			})
			.map(([name]) => name);

		expect(differing).toStrictEqual([]);
	});

	it("has a registered migration with the same SQL for every file on disk", () => {
		const registered = registeredMigrations();
		const unregistered = shippedFiles().filter(
			(name) => registered.get(name)?.sql !== shippedFile(name),
		);

		expect(unregistered).toStrictEqual([]);
	});

	it("hashes each pair to the same checksum", () => {
		for (const [name, migration] of registeredMigrations()) {
			if (!existsSync(new URL(name, migrationsDirectory))) {
				continue;
			}
			expect(migrationChecksum({ version: 0, name, sql: shippedFile(name) })).toBe(
				migrationChecksum({ version: 0, name, sql: migration.sql }),
			);
		}
	});

	it("notices a single changed byte", () => {
		const shipped = shippedFile("0001_initial_schema.sql");

		expect(migrationChecksum({ version: 1, name: "x", sql: `${shipped} ` })).not.toBe(
			migrationChecksum({ version: 1, name: "x", sql: shipped }),
		);
	});

	it("ships plans numbered one after another from 1", () => {
		for (const mode of EVERY_IDENTITY_MODE) {
			const versions = coreMigrations(mode).map((migration) => migration.version);
			expect(versions).toStrictEqual(versions.map((_version, index) => index + 1));
		}
	});

	it("ships the plan in the order its migrations were written", () => {
		expect(coreMigrations("username").map((migration) => migration.name)).toEqual([
			"initial_schema",
			"identity_username",
			"security_state",
			"token_mac",
			"pending_password_reset",
			"recovery_disabled",
			"passkey_recovery",
			"verified_attestation",
			"proof_of_work",
			"webauthn_challenge_pending",
		]);
	});
});
