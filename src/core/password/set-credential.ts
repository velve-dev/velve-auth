import { changeReplacingTheSession, type RouteServices } from "../auth/routes.js";
import { type Actor, actorOfResolvedSession } from "../db/actor.js";
import type { SetPasswordResult } from "../flows/results.js";
import { ConcealedError, type ConcealedReason, VelveError } from "../http/error-map.js";
import type { RequestContext } from "../http/route.js";
import { equalsInConstantTime } from "../keys/constant-time.js";
import type { SecurityStateRead } from "../security-state/read.js";
import { sealChange } from "../security-state/runtime.js";
import { componentsAfter } from "../security-state/sealing.js";
import type { SessionResolution } from "../session/service.js";
import { createArgon2idHash } from "./argon2.js";
import { createPasswordCredentialRepository } from "./credential.js";
import { storedMemoryCeilingKiB } from "./limits.js";
import { acceptNewPassword } from "./policy.js";
import { CREATED_SCHEME } from "./scheme.js";
import type { PasswordEnvironment } from "./verify.js";

export async function refuseIfCredentialExists(
	environment: PasswordEnvironment,
	actor: Actor,
): Promise<void> {
	//set never replaces a stored PHC credential without the current password
	if ((await environment.credentials.findOwnedBy({ actor })) !== null) {
		throw new VelveError("factor_already_enrolled");
	}
}

const REFUSAL_BY_PATH = {
	password_set: "session_issue_missed_on_password_set",
	password_change: "session_issue_missed_on_password_change",
} as const satisfies Record<string, ConcealedReason>;

//a set finds no password and a change finds the one it verified, both in the read under the lock (S-INTEG-4)
function refuseUnlessTheReadHoldsTheCheckedPassword(
	read: SecurityStateRead,
	checkedPhc: Uint8Array<ArrayBuffer> | null,
): void {
	if (checkedPhc === null) {
		if (read.password !== null) {
			throw new VelveError("factor_already_enrolled");
		}
		return;
	}
	if (read.password === null || !equalsInConstantTime(read.password.phc, checkedPhc)) {
		throw new ConcealedError("password_mismatch");
	}
}

//the hash is derived before the transaction so no KDF runs under a row lock (E-1185)
export async function replacePasswordOfSession(
	services: RouteServices,
	environment: PasswordEnvironment,
	context: RequestContext,
	input: {
		readonly completes: "password_set" | "password_change";
		readonly resolved: SessionResolution;
		readonly newPassword: string;
		readonly checkedPhc: Uint8Array<ArrayBuffer> | null;
	},
): Promise<SetPasswordResult> {
	const accepted = await acceptNewPassword(input.newPassword, services.password);
	const phc = await environment.semaphore.run(() =>
		createArgon2idHash(accepted.bytes, services.password.argon2id),
	);
	const actor = actorOfResolvedSession(input.resolved);
	const { replaced } = await changeReplacingTheSession(
		services,
		context,
		{
			adds: false,
			proves: "password",
			completes: input.completes,
			reason: "password_changed",
		},
		(change) =>
			sealChange(
				services.securityState,
				actor,
				{
					epoch: "raise",
					write: async (transaction, read) => {
						await change.guard(transaction, read);
						refuseUnlessTheReadHoldsTheCheckedPassword(read, input.checkedPhc);
						const passwords = createPasswordCredentialRepository({
							driver: transaction,
							keys: services.keys,
							schema: services.schema,
							memoryCeilingKiB: storedMemoryCeilingKiB(services.password.argon2id.memoryKiB),
						});
						//a checked current password renews only if it was written before the sign-in (E-3959)
						if (input.checkedPhc !== null) {
							change.checkedACredentialWrittenAt(await passwords.writtenAtOwnedBy({ actor }));
						}
						const stored = await passwords.write({
							actor,
							phc,
							//the password is recorded as set by the session this change issues (E-626)
							setBySessionId: change.replacementSessionId,
							scheme: CREATED_SCHEME,
						});
						await change.endEverySession(transaction);
						return stored;
					},
					after: (read, stored) =>
						componentsAfter(read, {
							password: {
								phc: stored.ciphertext,
								keyVersion: stored.keyVersion,
								scheme: CREATED_SCHEME,
								setBySessionId: change.replacementSessionId,
							},
						}),
					afterSeal: (transaction, sealed) => change.replaceTheCaller(transaction, sealed),
				},
				{ refusal: REFUSAL_BY_PATH[input.completes] },
			),
	);
	return replaced;
}
