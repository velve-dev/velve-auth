import { describe, expect, it } from "vitest";
import * as api from "../src/index.js";

describe("the maintenance refusal can be caught by class", () => {
	it("exports SecurityStateMaintenanceError as a value, as VelveStartupError is", () => {
		expect(typeof (api as Record<string, unknown>).VelveStartupError).toBe("function");
		expect(typeof (api as Record<string, unknown>).SecurityStateMaintenanceError).toBe("function");
	});
});
