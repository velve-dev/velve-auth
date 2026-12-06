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
 * publish.yml runs this check as the last step of the publish job, after the tarball is on the
 * registry and the tag is pushed. A `next` that the maintainer has not yet removed is something
 * only they can fix, and it says nothing about the release that just went out, so it must be a
 * warning the run shows and not a failure that turns a good release red.
 */
describe("a dist-tag older than latest is a warning after a publish, not a failure", () => {
	it("passes a release whose own tag is right while next is left on an older version", async () => {
		const url = await registryWhere("3.0.0", { latest: "3.0.0", next: "1.0.0-next.2" });

		const outcome = await check(url, "latest", "3.0.0");

		expect(outcome.code).toBe(0);
		expect(outcome.output).toContain("::warning::");
		expect(outcome.output).toContain("npm dist-tag rm @velve/auth next");
	});

	it("passes a release while another tag names something it cannot rank, and warns", async () => {
		const url = await registryWhere("3.0.0", { latest: "3.0.0", odd: "not-a-version" });

		const outcome = await check(url, "latest", "3.0.0");

		expect(outcome.code).toBe(0);
		expect(outcome.output).toContain("::warning::");
	});

	/** The warning must not swallow what is wrong with the release itself. */
	it("still fails when the tag the release was published under does not name it", async () => {
		const url = await registryWhere("3.0.0", { latest: "2.0.2", next: "1.0.0-next.2" });

		expect((await check(url, "latest", "3.0.0")).code).not.toBe(0);
	});
});
