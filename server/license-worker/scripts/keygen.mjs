#!/usr/bin/env node
/**
 * Ed25519 keypair & local dev lease generator for CrimsonBrowser licensing.
 * Uses Node.js built-in `node:crypto` (zero external dependencies).
 *
 * Usage:
 *   node scripts/keygen.mjs generate [--json]
 *   node scripts/keygen.mjs sign-dev-lease [--private-key <pkcs8_b64>]
 *       [--sub <id>] [--tier pro] [--ttl 900] [--grace 900] [--seats 5]
 *       [--machine <hex>] [--nonce <64hex>] [--sealed-key <64hex>] [--json]
 */

import {
	createPrivateKey,
	createPublicKey,
	generateKeyPairSync,
	randomBytes,
	sign,
} from "node:crypto";

const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function base64UrlEncode(buf) {
	return Buffer.from(buf)
		.toString("base64")
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/g, "");
}

function rawPubkeyHexFromPublicKey(publicKey) {
	const spki = publicKey.export({ format: "der", type: "spki" });
	if (
		spki.length !== 44 ||
		!spki.subarray(0, 12).equals(SPKI_ED25519_PREFIX)
	) {
		throw new Error("Unexpected Ed25519 SPKI DER length");
	}
	return spki.subarray(12).toString("hex");
}

function generateKeypair() {
	const { publicKey, privateKey } = generateKeyPairSync("ed25519");
	const pkcs8Der = privateKey.export({ format: "der", type: "pkcs8" });
	return {
		private_key_pkcs8_b64: pkcs8Der.toString("base64"),
		pubkey_hex: rawPubkeyHexFromPublicKey(publicKey),
	};
}

function parseFlags(argv) {
	const flags = {};
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i];
		if (!arg.startsWith("--")) continue;
		const eq = arg.indexOf("=");
		if (eq >= 0) {
			flags[arg.slice(2, eq)] = arg.slice(eq + 1);
		} else {
			const next = argv[i + 1];
			if (next !== undefined && !next.startsWith("--")) {
				flags[arg.slice(2)] = next;
				i += 1;
			} else {
				flags[arg.slice(2)] = true;
			}
		}
	}
	return flags;
}

function printHelp() {
	process.stdout.write(
		[
			"CrimsonBrowser Ed25519 License Keygen & Dev Lease CLI",
			"",
			"Usage:",
			"  node scripts/keygen.mjs generate [--json]",
			"  node scripts/keygen.mjs sign-dev-lease [options]",
			"",
			"Commands:",
			"  generate        Generate a fresh Ed25519 keypair (PKCS#8 base64 + 64-hex pubkey)",
			"  sign-dev-lease  Sign a local dev lease matching the 0058 C++ wire contract",
			"",
			"Options for sign-dev-lease:",
			"  --private-key <b64>   Base64 PKCS#8 Ed25519 private key (ephemeral if omitted)",
			"  --sub <id>            Subject / customer ID (default: dev-local)",
			"  --tier <tier>         Tier name: pro | enterprise (default: pro)",
			"  --ttl <sec>           Lease TTL in seconds (default: 900)",
			"  --grace <sec>         Grace window in seconds (default: 900)",
			"  --seats <n>           Max concurrent seats (default: 5)",
			"  --machine <hex>       Optional 16-hex machine fingerprint prefix",
			"  --nonce <64hex>       Optional 64-char hex nonce",
			"  --sealed-key <64hex>  Optional 64-char hex sealed_key",
			"  --json                Emit machine-readable JSON",
			"",
		].join("\n"),
	);
}

function runSignDevLease(flags) {
	let privateKeyB64 = flags["private-key"];
	let pubkeyHex;
	let privateKeyObj;

	if (privateKeyB64) {
		const der = Buffer.from(String(privateKeyB64).trim(), "base64");
		privateKeyObj = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
		pubkeyHex = rawPubkeyHexFromPublicKey(createPublicKey(privateKeyObj));
	} else {
		const generated = generateKeypair();
		privateKeyB64 = generated.private_key_pkcs8_b64;
		pubkeyHex = generated.pubkey_hex;
		privateKeyObj = createPrivateKey({
			key: Buffer.from(privateKeyB64, "base64"),
			format: "der",
			type: "pkcs8",
		});
	}

	const nowSec = Math.floor(Date.now() / 1000);
	const ttl = Number.parseInt(String(flags.ttl ?? "900"), 10);
	const grace = Number.parseInt(String(flags.grace ?? "900"), 10);
	const seats = Number.parseInt(String(flags.seats ?? "5"), 10);
	const nonce = String(flags.nonce ?? randomBytes(32).toString("hex")).toLowerCase();
	const sealedKey = String(
		flags["sealed-key"] ?? randomBytes(32).toString("hex"),
	).toLowerCase();

	const payload = {
		v: 1,
		sub: String(flags.sub ?? "dev-local"),
		tier: String(flags.tier ?? "pro"),
		iat: nowSec,
		exp: nowSec + ttl,
		grace,
		nonce,
		machine: String(flags.machine ?? "").toLowerCase().slice(0, 16),
		seats,
		sealed_key: sealedKey,
	};

	const payloadBytes = Buffer.from(JSON.stringify(payload), "utf8");
	const sig = sign(null, payloadBytes, privateKeyObj);
	const lease = `${base64UrlEncode(payloadBytes)}.${base64UrlEncode(sig)}`;

	const out = {
		lease,
		payload,
		pubkey_hex: pubkeyHex,
		private_key_pkcs8_b64: privateKeyB64,
	};
	if (flags.json) {
		process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
		return;
	}
	process.stdout.write(
		[
			`CRIMSON_LICENSE_PUBKEY=${pubkeyHex}`,
			`CRIMSON_LEASE=${lease}`,
			`# payload: ${JSON.stringify(payload)}`,
			"",
		].join("\n"),
	);
}

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h")) {
	printHelp();
	process.exit(0);
}

const cmd = args[0] && !args[0].startsWith("--") ? args[0] : "generate";
const flags = parseFlags(args.slice(cmd === args[0] ? 1 : 0));

if (cmd === "generate") {
	const pair = generateKeypair();
	if (flags.json) {
		process.stdout.write(`${JSON.stringify(pair, null, 2)}\n`);
	} else {
		process.stdout.write(
			[
				"# Cloudflare Worker secret (wrangler secret put ED25519_PRIVATE_KEY):",
				`ED25519_PRIVATE_KEY=${pair.private_key_pkcs8_b64}`,
				"",
				"# Chromium build flag (export CRIMSON_LICENSE_PUBKEY before build.sh):",
				`CRIMSON_LICENSE_PUBKEY=${pair.pubkey_hex}`,
				"",
			].join("\n"),
		);
	}
} else if (cmd === "sign-dev-lease") {
	runSignDevLease(flags);
} else {
	process.stderr.write(`Unknown command: ${cmd}\n`);
	printHelp();
	process.exit(1);
}
