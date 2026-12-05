/**
 * CrimsonBrowser Cloudflare Worker Ed25519 License & Seat Lease Server.
 *
 * Wire contract (shared byte-for-byte with C++ 0058-network-license-runtime,
 * Python crimson.licensing, and TypeScript crimson/licensing):
 *   lease = base64url_no_pad(payload_json_utf8) + "." + base64url_no_pad(ed25519_sig_64B)
 *   Ed25519 signs the raw UTF-8 payload JSON bytes.
 */

export interface KVNamespaceLike {
	get(key: string): Promise<string | null>;
	put(
		key: string,
		value: string,
		options?: { expirationTtl?: number },
	): Promise<void>;
	delete(key: string): Promise<void>;
}

export interface Env {
	LICENSES: KVNamespaceLike;
	SEATS: KVNamespaceLike;
	/** Base64-encoded PKCS#8 Ed25519 private key (from scripts/keygen.mjs). */
	ED25519_PRIVATE_KEY: string;
	/** Shared secret protecting /v1/admin/* endpoints. */
	ADMIN_TOKEN: string;
	LEASE_TTL_SECONDS?: string;
	LEASE_GRACE_SECONDS?: string;
	REFRESH_RATIO?: string;
}

export interface LicenseRecord {
	sub: string;
	tier: "pro" | "enterprise" | string;
	max_seats: number;
	expires_at: number | null;
	revoked: boolean;
	created_at: number;
}

export interface SeatEntry {
	machine: string;
	exp: number;
	updated_at: number;
}

export interface SeatIndex {
	sessions: Record<string, SeatEntry>;
}

export interface LeasePayload {
	v: 1;
	sub: string;
	tier: string;
	iat: number;
	exp: number;
	grace: number;
	nonce: string;
	machine: string;
	seats: number;
	sealed_key: string;
}

const DEFAULT_LEASE_TTL = 900;
const DEFAULT_LEASE_GRACE = 900;
const DEFAULT_REFRESH_RATIO = 0.66;
const MIN_REFRESH_SECONDS = 30;
const TEXT_ENCODER = new TextEncoder();

export function base64UrlEncode(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary)
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/g, "");
}

export function base64Decode(input: string): Uint8Array {
	const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
	const pad = (4 - (normalized.length % 4)) % 4;
	const binary = atob(normalized + "=".repeat(pad));
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		out[i] = binary.charCodeAt(i);
	}
	return out;
}

export function bytesToHex(bytes: Uint8Array): string {
	let out = "";
	for (let i = 0; i < bytes.length; i++) {
		out += bytes[i].toString(16).padStart(2, "0");
	}
	return out;
}

export function randomHex(numBytes: number): string {
	const buf = new Uint8Array(numBytes);
	crypto.getRandomValues(buf);
	return bytesToHex(buf);
}

export async function sha256Hex(input: string): Promise<string> {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		TEXT_ENCODER.encode(input),
	);
	return bytesToHex(new Uint8Array(digest));
}

/** Constant-time string comparison (hashes both inputs to fixed 32-byte length). */
export async function constantTimeEqual(
	a: string,
	b: string,
): Promise<boolean> {
	const [da, db] = await Promise.all([
		crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(a)),
		crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(b)),
	]);
	const ba = new Uint8Array(da);
	const bb = new Uint8Array(db);
	let diff = a.length ^ b.length;
	for (let i = 0; i < ba.length; i++) {
		diff |= ba[i] ^ bb[i];
	}
	return diff === 0;
}

let cachedPrivateKeySource = "";
let cachedPrivateKey: CryptoKey | null = null;

async function importEd25519PrivateKey(pkcs8Base64: string): Promise<CryptoKey> {
	const trimmed = pkcs8Base64.trim();
	if (cachedPrivateKey && cachedPrivateKeySource === trimmed) {
		return cachedPrivateKey;
	}
	const der = base64Decode(trimmed);
	const key = await crypto.subtle.importKey(
		"pkcs8",
		der,
		{ name: "Ed25519" },
		false,
		["sign"],
	);
	cachedPrivateKey = key;
	cachedPrivateKeySource = trimmed;
	return key;
}

export async function signLeasePayload(
	payload: LeasePayload,
	privateKeyPkcs8Base64: string,
): Promise<string> {
	const key = await importEd25519PrivateKey(privateKeyPkcs8Base64);
	const payloadBytes = TEXT_ENCODER.encode(JSON.stringify(payload));
	const sigBuf = await crypto.subtle.sign("Ed25519", key, payloadBytes);
	return `${base64UrlEncode(payloadBytes)}.${base64UrlEncode(new Uint8Array(sigBuf))}`;
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"content-type": "application/json; charset=utf-8",
			"cache-control": "no-store",
		},
	});
}

async function readJsonBody(
	request: Request,
): Promise<Record<string, unknown>> {
	const text = await request.text();
	if (!text.trim()) return {};
	try {
		const parsed = JSON.parse(text);
		return parsed && typeof parsed === "object" && !Array.isArray(parsed)
			? (parsed as Record<string, unknown>)
			: {};
	} catch {
		return {};
	}
}

function extractBearerToken(request: Request): string {
	const auth = request.headers.get("authorization") ?? "";
	const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
	return match ? match[1].trim() : "";
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
	if (!raw) return fallback;
	const parsed = Number.parseInt(raw, 10);
	return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function parseRefreshRatio(raw: string | undefined): number {
	if (!raw) return DEFAULT_REFRESH_RATIO;
	const parsed = Number.parseFloat(raw);
	return Number.isFinite(parsed) && parsed > 0.1 && parsed < 0.95
		? parsed
		: DEFAULT_REFRESH_RATIO;
}

function sanitizeMachine(raw: unknown): string {
	if (typeof raw !== "string") return "";
	const cleaned = raw.trim().toLowerCase();
	if (!/^[0-9a-f]{1,64}$/.test(cleaned)) return "";
	return cleaned.slice(0, 16);
}

function licenseKvKey(keyHash: string): string {
	return `key:${keyHash}`;
}

function seatIndexKvKey(sub: string): string {
	return `seatset:${sub}`;
}

async function loadLicense(
	env: Env,
	rawKey: string,
): Promise<{ record: LicenseRecord | null; keyHash: string }> {
	const keyHash = await sha256Hex(rawKey);
	const stored = await env.LICENSES.get(licenseKvKey(keyHash));
	if (!stored) return { record: null, keyHash };
	try {
		return { record: JSON.parse(stored) as LicenseRecord, keyHash };
	} catch {
		return { record: null, keyHash };
	}
}

async function loadSeatIndex(
	env: Env,
	sub: string,
	nowSec: number,
): Promise<SeatIndex> {
	const raw = await env.SEATS.get(seatIndexKvKey(sub));
	const sessions: Record<string, SeatEntry> = {};
	if (raw) {
		try {
			const parsed = JSON.parse(raw) as SeatIndex;
			for (const [sid, entry] of Object.entries(parsed.sessions ?? {})) {
				if (entry && typeof entry.exp === "number" && entry.exp > nowSec) {
					sessions[sid] = entry;
				}
			}
		} catch {
			// Start with clean index if corrupted.
		}
	}
	return { sessions };
}

async function saveSeatIndex(
	env: Env,
	sub: string,
	index: SeatIndex,
	ttlSec: number,
): Promise<void> {
	await env.SEATS.put(seatIndexKvKey(sub), JSON.stringify(index), {
		expirationTtl: Math.max(60, ttlSec),
	});
}

async function handleLeaseOrHeartbeat(
	request: Request,
	env: Env,
	isHeartbeat: boolean,
): Promise<Response> {
	const body = await readJsonBody(request);
	const rawKey =
		extractBearerToken(request) ||
		(typeof body.license_key === "string" ? body.license_key.trim() : "");

	if (!rawKey) {
		return jsonResponse(
			{
				error: "missing_license_key",
				key_length: 0,
				message:
					"Missing license key (received key length: 0 chars). Pass Authorization: Bearer <CRIMSON_LICENSE_KEY>.",
			},
			401,
		);
	}

	const { record } = await loadLicense(env, rawKey);
	if (!record) {
		return jsonResponse(
			{
				error: "invalid_license_key",
				key_length: rawKey.length,
				message: `License key is invalid or unrecognized (received key length: ${rawKey.length} chars; verify the key was not truncated).`,
			},
			401,
		);
	}

	const nowSec = Math.floor(Date.now() / 1000);
	if (record.revoked) {
		return jsonResponse(
			{
				error: "license_revoked",
				sub: record.sub,
				message: `License for '${record.sub}' has been revoked.`,
			},
			403,
		);
	}
	if (record.expires_at !== null && nowSec >= record.expires_at) {
		return jsonResponse(
			{
				error: "license_expired",
				sub: record.sub,
				expires_at: record.expires_at,
				message: `License for '${record.sub}' expired at ${record.expires_at}.`,
			},
			403,
		);
	}

	const ttl = parsePositiveInt(env.LEASE_TTL_SECONDS, DEFAULT_LEASE_TTL);
	const grace = parsePositiveInt(env.LEASE_GRACE_SECONDS, DEFAULT_LEASE_GRACE);
	const ratio = parseRefreshRatio(env.REFRESH_RATIO);

	const machine = sanitizeMachine(body.machine);
	let sessionId =
		typeof body.session_id === "string" && body.session_id.trim()
			? body.session_id.trim().slice(0, 64)
			: "";

	if (isHeartbeat && !sessionId) {
		return jsonResponse(
			{
				error: "missing_session_id",
				message: "POST /v1/heartbeat requires a session_id.",
			},
			400,
		);
	}
	if (!sessionId) {
		sessionId = randomHex(16);
	}

	const seatIndex = await loadSeatIndex(env, record.sub, nowSec);
	const activeCount = Object.keys(seatIndex.sessions).length;
	const alreadyActive = Object.hasOwn(seatIndex.sessions, sessionId);

	if (!alreadyActive && activeCount >= record.max_seats) {
		return jsonResponse(
			{
				error: "seat_limit_reached",
				sub: record.sub,
				active_seats: activeCount,
				max_seats: record.max_seats,
				message: `Seat limit reached for '${record.sub}' (${activeCount}/${record.max_seats} active sessions).`,
			},
			429,
		);
	}

	const exp =
		record.expires_at !== null
			? Math.min(nowSec + ttl, record.expires_at)
			: nowSec + ttl;
	const effectiveTtl = Math.max(1, exp - nowSec);
	const effectiveGrace =
		record.expires_at !== null
			? Math.max(0, Math.min(grace, record.expires_at - exp))
			: grace;

	seatIndex.sessions[sessionId] = {
		machine,
		exp: exp + effectiveGrace,
		updated_at: nowSec,
	};
	await saveSeatIndex(env, record.sub, seatIndex, effectiveTtl + effectiveGrace + 60);

	const payload: LeasePayload = {
		v: 1,
		sub: record.sub,
		tier: record.tier,
		iat: nowSec,
		exp,
		grace: effectiveGrace,
		nonce: randomHex(32),
		machine,
		seats: record.max_seats,
		sealed_key: randomHex(32),
	};

	const lease = await signLeasePayload(payload, env.ED25519_PRIVATE_KEY);
	const refreshAfterSec = Math.max(
		MIN_REFRESH_SECONDS,
		Math.floor(effectiveTtl * ratio),
	);

	return jsonResponse({
		lease,
		payload,
		session_id: sessionId,
		refresh_after_sec: refreshAfterSec,
	});
}

async function authorizeAdmin(request: Request, env: Env): Promise<boolean> {
	if (!env.ADMIN_TOKEN) return false;
	const token = extractBearerToken(request);
	if (!token) return false;
	return constantTimeEqual(token, env.ADMIN_TOKEN);
}

async function handleAdminCreateKey(
	request: Request,
	env: Env,
): Promise<Response> {
	if (!(await authorizeAdmin(request, env))) {
		return jsonResponse({ error: "unauthorized" }, 401);
	}
	const body = await readJsonBody(request);
	const sub = typeof body.sub === "string" ? body.sub.trim() : "";
	if (!sub) {
		return jsonResponse({ error: "invalid_sub", message: "sub is required" }, 400);
	}
	const tier =
		typeof body.tier === "string" && body.tier.trim()
			? body.tier.trim()
			: "pro";
	const maxSeats =
		typeof body.max_seats === "number" &&
		Number.isInteger(body.max_seats) &&
		body.max_seats >= 1
			? body.max_seats
			: 1;
	const expiresAt =
		typeof body.expires_at === "number" && Number.isFinite(body.expires_at)
			? Math.floor(body.expires_at)
			: null;
	const rawKey =
		typeof body.license_key === "string" && body.license_key.trim()
			? body.license_key.trim()
			: `crim_live_${randomHex(24)}`;

	const keyHash = await sha256Hex(rawKey);
	const record: LicenseRecord = {
		sub,
		tier,
		max_seats: maxSeats,
		expires_at: expiresAt,
		revoked: false,
		created_at: Math.floor(Date.now() / 1000),
	};
	await env.LICENSES.put(licenseKvKey(keyHash), JSON.stringify(record));

	return jsonResponse(
		{
			ok: true,
			license_key: rawKey,
			key_hash: keyHash,
			...record,
		},
		201,
	);
}

async function handleAdminRevokeKey(
	request: Request,
	env: Env,
	keyParam: string,
): Promise<Response> {
	if (!(await authorizeAdmin(request, env))) {
		return jsonResponse({ error: "unauthorized" }, 401);
	}
	const decoded = decodeURIComponent(keyParam).trim();
	if (!decoded) {
		return jsonResponse({ error: "missing_key" }, 400);
	}
	const keyHash = decoded.startsWith("sha256:")
		? decoded.slice("sha256:".length).toLowerCase()
		: await sha256Hex(decoded);

	const stored = await env.LICENSES.get(licenseKvKey(keyHash));
	if (!stored) {
		return jsonResponse({ error: "not_found" }, 404);
	}
	const record = JSON.parse(stored) as LicenseRecord;
	record.revoked = true;
	await env.LICENSES.put(licenseKvKey(keyHash), JSON.stringify(record));
	return jsonResponse({ ok: true, revoked: true, sub: record.sub, key_hash: keyHash });
}

export async function handleRequest(
	request: Request,
	env: Env,
): Promise<Response> {
	const url = new URL(request.url);
	const { pathname } = url;
	const method = request.method.toUpperCase();

	if (method === "GET" && pathname === "/health") {
		return jsonResponse({
			ok: true,
			service: "crimson-license",
			time: Math.floor(Date.now() / 1000),
		});
	}
	if (method === "POST" && pathname === "/v1/lease") {
		return handleLeaseOrHeartbeat(request, env, false);
	}
	if (method === "POST" && pathname === "/v1/heartbeat") {
		return handleLeaseOrHeartbeat(request, env, true);
	}
	if (method === "POST" && pathname === "/v1/admin/keys") {
		return handleAdminCreateKey(request, env);
	}
	if (method === "DELETE" && pathname.startsWith("/v1/admin/keys/")) {
		return handleAdminRevokeKey(
			request,
			env,
			pathname.slice("/v1/admin/keys/".length),
		);
	}
	return jsonResponse({ error: "not_found" }, 404);
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		return handleRequest(request, env);
	},
};
