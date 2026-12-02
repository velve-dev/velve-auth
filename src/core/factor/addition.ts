import type { Driver } from "../db/driver.js";
import type { SecurityStateRead } from "../security-state/read.js";

/** what a write that adds a way in checks under the account lock first, built by the route that resolved the caller's session */
export type AdditionGuard = (transaction: Driver, read: SecurityStateRead) => Promise<void>;
