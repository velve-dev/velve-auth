import { describe, expect, it } from "vitest";
import { OAUTH_FACTORS } from "../src/core/oauth/service.js";

describe("the factor list every OAuth session in the process shares", () => {
	it("cannot be changed, so no caller or plugin adds a factor to a later session", () => {
		expect(Object.isFrozen(OAUTH_FACTORS)).toBe(true);
		expect(() => (OAUTH_FACTORS as unknown as string[]).push("totp")).toThrow(TypeError);
		expect(() => {
			(OAUTH_FACTORS as unknown as string[])[0] = "password";
		}).toThrow(TypeError);
		expect(OAUTH_FACTORS).toStrictEqual(["oauth"]);
	});
});
