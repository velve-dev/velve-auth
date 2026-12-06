import { execFile } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";

const run = promisify(execFile);
const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));
const TOOL = `${repositoryRoot}tools/check-published-version.mjs`;
const NAME = "@velve/auth";

let registry: Server | undefined;

afterEach(async () => {
	if (registry !== undefined) {
		await new Promise((resolve) => registry?.close(resolve));
		registry = undefined;
	}
});

/** A registry answering the two reads the check makes, so only the dist-tags vary. */
async function registryWhere(version: string, distTags: Record<string, string>): Promise<string> {
	const server = createServer((request, response) => {
		const body = request.url?.includes("/dist-tags") ? distTags : { version };
		response.writeHead(200, { "content-type": "application/json" });
		response.end(JSON.stringify(body));
	});
	registry = server;
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

interface Outcome {
	code: number;
	output: string;
}

function check(registryUrl: string, distTag: string, version: string): Promise<Outcome> {
	return run(process.execPath, [TOOL, distTag, NAME, version], {
		env: { ...process.env, VELVE_REGISTRY: registryUrl, VELVE_REGISTRY_DEADLINE_MS: "2000" },
	}).then(
		({ stdout, stderr }) => ({ code: 0, output: `${stdout}${stderr}` }),
		(failure: { code?: number; stdout?: string; stderr?: string }) => ({
			code: failure.code ?? 1,
			output: `${failure.stdout ?? ""}${failure.stderr ?? ""}`,
		}),
	);
}

/**
 * `npm install @velve/auth@next` installs whatever the `next` dist-tag names, and the publish moves
 * only the tag it publishes under. A tag left behind `latest` is something only the maintainer can
 * fix and says nothing about the release just published, so the check warns and passes.
 */
describe("a dist-tag older than latest is reported as a warning", () => {
	it("warns about a next older than latest and still passes", async () => {
		const url = await registryWhere("2.0.1", { latest: "2.0.1", next: "1.0.0-next.2" });

		const outcome = await check(url, "latest", "2.0.1");

		expect(outcome.code).toBe(0);
		expect(outcome.output).toContain("::warning::The dist-tag next points at 1.0.0-next.2");
	});

	it("names the command that removes the tag", async () => {
		const url = await registryWhere("2.0.1", { latest: "2.0.1", next: "1.0.0-next.2" });

		expect((await check(url, "latest", "2.0.1")).output).toContain(
			"npm dist-tag rm @velve/auth next",
		);
	});

	/** A release outranks each of its own prereleases, so a `next` left on the prerelease of the
	 * version `latest` now names is as stale as one left a major behind. Any tag counts. */
	it.each([
		[{ latest: "3.0.0", next: "3.0.0-next.4" }, "next"],
		[{ latest: "3.0.0", beta: "2.9.9" }, "beta"],
		[{ latest: "3.0.0", next: "3.0.0-rc.1", legacy: "1.1.0" }, "legacy"],
	])("warns about %o, naming %s", async (tags, stale) => {
		const url = await registryWhere("3.0.0", tags);

		const outcome = await check(url, "latest", "3.0.0");

		expect(outcome.code).toBe(0);
		expect(outcome.output).toContain(`::warning::The dist-tag ${stale} points at`);
	});

	it.each([
		{ latest: "3.0.0" },
		{ latest: "3.0.0", next: "3.0.0" },
		{ latest: "3.0.0", next: "3.0.1-next.1" },
		{ latest: "3.0.0", next: "3.1.0-next.10" },
		{ latest: "3.0.0", next: "10.0.0-alpha" },
	])("passes %o without a warning, where no tag is behind latest", async (tags) => {
		const url = await registryWhere("3.0.0", tags);

		const outcome = await check(url, "latest", "3.0.0");

		expect(outcome.code).toBe(0);
		expect(outcome.output).not.toContain("::warning::");
	});

	/** Precedence is semver's and not the string order: 3.0.0 sorts before 10.0.0 as text and after
	 * it as a version, and a prerelease number compares as a number. */
	it("compares the numbers as numbers", async () => {
		const url = await registryWhere("10.0.0", { latest: "10.0.0", next: "9.10.0" });

		expect((await check(url, "latest", "10.0.0")).output).toContain(
			"::warning::The dist-tag next points at 9.10.0",
		);
	});

	it("compares prerelease numbers as numbers, and still fails on latest naming a prerelease", async () => {
		const url = await registryWhere("1.0.0-next.10", {
			latest: "1.0.0-next.10",
			next: "1.0.0-next.9",
		});

		const outcome = await check(url, "next", "1.0.0-next.9");

		expect(outcome.code).not.toBe(0);
		expect(outcome.output).toContain("::warning::The dist-tag next points at 1.0.0-next.9");
	});

	it("warns about a tag it cannot rank rather than passing it silently", async () => {
		const url = await registryWhere("3.0.0", { latest: "3.0.0", odd: "not-a-version" });

		const outcome = await check(url, "latest", "3.0.0");

		expect(outcome.code).toBe(0);
		expect(outcome.output).toContain("::warning::The dist-tag odd points at not-a-version");
	});
});
