import { b64urlEncode, ed25519Sign } from "../src/licensing.js";

export function makeSignedLease(
	seed: Buffer,
	overrides: Partial<Record<string, unknown>> = {},
): { lease: string; payload: Record<string, unknown> } {
	const now = Math.floor(Date.now() / 1000);
	const payload: Record<string, unknown> = {
		v: 1,
		sub: "acct_ts_test",
		tier: "pro",
		iat: now,
		exp: now + 3600,
		grace: 900,
		nonce: "a1".repeat(32),
		machine: "",
		seats: 4,
		sealed_key: "b2".repeat(32),
		...overrides,
	};
	const payloadBytes = Buffer.from(JSON.stringify(payload), "utf8");
	const sig = ed25519Sign(seed, payloadBytes);
	return {
		lease: `${b64urlEncode(payloadBytes)}.${b64urlEncode(sig)}`,
		payload,
	};
}
