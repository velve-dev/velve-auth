import { defineConfig } from "vitest/config";

//concurrency tests run alone after every other file so no other file holds a connection
const CONCURRENCY_FILES = ["test/**/*-race.test.ts", "test/**/*-concurrency.test.ts"];

//the release tier restarts a process, removes an optional dependency or reads the packed package
const RELEASE_FILES = ["test/**/*.release.test.ts"];
const RUNS_ALONE_AFTERWARDS = { groupOrder: 1 };

//vitest reads file parallelism only at the root
const ONE_FILE_AT_A_TIME = false;

export default defineConfig({
	test: {
		environment: "node",
		testTimeout: 30_000,
		fileParallelism: ONE_FILE_AT_A_TIME,
		coverage: { provider: "v8", include: ["src/**"] },
		projects: [
			{
				test: {
					name: "unit",
					include: ["test/**/*.test.ts"],
					exclude: [...CONCURRENCY_FILES, ...RELEASE_FILES],
					environment: "node",
					testTimeout: 30_000,
				},
			},
			{
				test: {
					name: "release",
					include: RELEASE_FILES,
					environment: "node",
					testTimeout: 120_000,
				},
			},
			{
				test: {
					name: "concurrency",
					include: CONCURRENCY_FILES,
					environment: "node",
					testTimeout: 60_000,
					fileParallelism: false,
					sequence: RUNS_ALONE_AFTERWARDS,
				},
			},
		],
	},
});
