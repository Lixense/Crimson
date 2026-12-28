/**
 * Managed userspace L3-to-SOCKS5 tunnels (WireGuard, AmneziaWG) and
 * multi-transport proxy helpers (MASQUE `quic://`, `wireproxy`, `sing-box`,
 * `xray`, `mihomo`).
 *
 * TypeScript twin of `python/src/crimson/tunnels.py`.
 * Runs completely unprivileged without OS TUN drivers or root/admin rights:
 * each managed tunnel binds strictly to `127.0.0.1:<ephemeral_port>` with
 * random RFC 1929 authentication, writes its temporary config at `0o600`, and
 * tears down cleanly on close, startup failure, or process exit.
 */

import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { ValueError } from "./exceptions.js";
import { INSTALL_DIR } from "./paths.js";

export type TunnelBackend =
	| "auto"
	| "wireproxy"
	| "sing-box"
	| "xray"
	| "mihomo"
	| "amneziawg";

export const TUNNEL_SCHEMES = ["wg", "wireguard", "awg", "amneziawg"] as const;
export const ANYTLS_SCHEMES = ["anytls"] as const;
export const MASQUE_SCHEMES = ["quic", "masque"] as const;
export const SUPPORTED_PROXY_SCHEMES = [
	"http",
	"https",
	"socks5",
	"socks5h",
	...ANYTLS_SCHEMES,
	...MASQUE_SCHEMES,
	...TUNNEL_SCHEMES,
] as const;
export const TUNNEL_BACKENDS = [
	"auto",
	"wireproxy",
	"sing-box",
	"xray",
	"mihomo",
	"amneziawg",
] as const;
export const AMNEZIAWG_INTERFACE_KEYS = [
	"jc",
	"jmin",
	"jmax",
	"s1",
	"s2",
	"h1",
	"h2",
	"h3",
	"h4",
] as const;

const AMNEZIAWG_CANONICAL_NAMES: Readonly<Record<string, string>> = {
	jc: "Jc",
	jmin: "Jmin",
	jmax: "Jmax",
	s1: "S1",
	s2: "S2",
	h1: "H1",
	h2: "H2",
	h3: "H3",
	h4: "H4",
};

const BACKEND_ENV_VARS: Readonly<Record<string, string>> = {
	wireproxy: "CRIMSON_WIREPROXY_PATH",
	"sing-box": "CRIMSON_SINGBOX_PATH",
	xray: "CRIMSON_XRAY_PATH",
	mihomo: "CRIMSON_MIHOMO_PATH",
	amneziawg: "CRIMSON_AWG_PATH",
};

const BACKEND_CANDIDATES: Readonly<Record<string, readonly string[]>> = {
	wireproxy: ["wireproxy"],
	"sing-box": ["sing-box"],
	xray: ["xray"],
	mihomo: ["mihomo", "clash-meta"],
	amneziawg: ["wireproxy-awg", "awgproxy", "mihomo"],
};

const DEFAULT_WG_ALLOWED_IPS: readonly string[] = ["0.0.0.0/0", "::/0"];
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "localhost"]);
const TUNNEL_SCHEME_SET = new Set<string>(TUNNEL_SCHEMES);
const ANYTLS_SCHEME_SET = new Set<string>(ANYTLS_SCHEMES);
const MASQUE_SCHEME_SET = new Set<string>(MASQUE_SCHEMES);
const TUNNEL_BACKEND_SET = new Set<string>(TUNNEL_BACKENDS);

const activeTunnels = new Set<WireGuardTunnel>();
const tunnelPlans = new Map<string, WireGuardTunnel>();
const MAX_TUNNEL_PLANS = 256;
let exitHookRegistered = false;

function ensureExitHook(): void {
	if (exitHookRegistered) return;
	exitHookRegistered = true;
	process.on("exit", () => {
		for (const tunnel of Array.from(activeTunnels)) {
			try {
				tunnel.stopSync();
			} catch {
				// Ignore shutdown error during process exit.
			}
		}
	});
}

export class TunnelError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "TunnelError";
	}
}

export class TunnelBinaryNotFoundError extends TunnelError {
	constructor(message: string) {
		super(message);
		this.name = "TunnelBinaryNotFoundError";
	}
}

export class WireGuardConfigError extends ValueError {
	constructor(message: string) {
		super(message);
		this.name = "WireGuardConfigError";
	}
}

export interface WireGuardPeer {
	publicKey: string;
	endpoint: string;
	allowedIps: string[];
	presharedKey?: string;
	persistentKeepalive?: number;
}

export interface WireGuardConfigData {
	privateKey: string;
	addresses: string[];
	peers: WireGuardPeer[];
	dns: string[];
	mtu?: number;
	amneziaParams: Record<string, number>;
	isAmneziawg: boolean;
}

export interface WireGuardConfigInputObject {
	type?: string;
	server?: string;
	configPath?: string;
	config_path?: string;
	wireguardConfig?: WireGuardConfigInput;
	wireguard_config?: WireGuardConfigInput;
	config?: WireGuardConfigInput;
	interface?: Record<string, unknown>;
	peers?: Record<string, unknown>[];
	peer?: Record<string, unknown>;
	privateKey?: string;
	private_key?: string;
	address?: string | string[];
	addresses?: string | string[];
	dns?: string | string[];
	mtu?: number;
	amneziaParams?: Record<string, number>;
	amnezia_params?: Record<string, number>;
	backend?: TunnelBackend;
	binaryPath?: string;
	binary_path?: string;
	healthcheckTimeout?: number;
	healthcheck_timeout?: number;
	healthcheckUrl?: string;
	healthcheck_url?: string;
	[key: string]: unknown;
}

export interface AnyTlsConfigData {
	type: "anytls";
	server: string;
	port: number;
	password: string;
	sni?: string;
	insecure: boolean;
	alpn: string[];
	clientFingerprint?: string;
	minIdleSession: number;
	idleSessionCheckInterval: number;
	idleSessionTimeout: number;
	udp: boolean;
	isAmneziawg: false;
}

export type AnyTlsConfigInput = AnyTlsConfigData | string | Record<string, unknown>;

export type TunnelConfigData = WireGuardConfigData | AnyTlsConfigData;

export type WireGuardConfigInput =
	| WireGuardConfigData
	| AnyTlsConfigData
	| string
	| WireGuardConfigInputObject;

export interface TunnelRuntimeOptions {
	backend?: TunnelBackend;
	binaryPath?: string;
	binary_path?: string;
	healthcheckTimeout?: number;
	healthcheck_timeout?: number;
	healthcheckUrl?: string;
	healthcheck_url?: string;
	preferAmneziawg?: boolean;
}

export interface WireGuardTunnelOptions {
	backend?: TunnelBackend;
	binaryPath?: string;
	binary_path?: string;
	bindHost?: string;
	bind_host?: string;
	port?: number;
	username?: string;
	password?: string;
	healthcheckTimeout?: number;
	healthcheck_timeout?: number;
	healthcheckUrl?: string;
	healthcheck_url?: string;
	_spawnFn?: (cmd: string[], cfgPath: string) => ChildProcess;
	_healthcheckFn?: (
		host: string,
		port: number,
		username: string,
		password: string,
		timeoutSec: number,
	) => Promise<boolean> | boolean;
}

function extractScheme(value: string): string | null {
	const idx = value.indexOf("://");
	if (idx <= 0) return null;
	return value.slice(0, idx).trim().toLowerCase();
}

function assertNoNewlines(value: string, label: string): string {
	if (value.includes("\r") || value.includes("\n")) {
		throw new WireGuardConfigError(
			`${label} must not contain newline characters.`,
		);
	}
	return value;
}

function splitCsv(raw: string): string[] {
	return raw
		.split(",")
		.map((part) => part.trim())
		.filter(Boolean);
}

function validateWgKey(value: string, fieldName: string): string {
	const cleaned = value.trim();
	if (!cleaned || cleaned.includes("\r") || cleaned.includes("\n")) {
		throw new WireGuardConfigError(
			`WireGuard ${fieldName} is empty or contains invalid characters.`,
		);
	}
	if (!/^[A-Za-z0-9+/]{43}=$/.test(cleaned)) {
		throw new WireGuardConfigError(
			`WireGuard ${fieldName} must be valid base64 (32 bytes).`,
		);
	}
	const buf = Buffer.from(cleaned, "base64");
	if (buf.length !== 32 || buf.toString("base64") !== cleaned) {
		throw new WireGuardConfigError(
			`WireGuard ${fieldName} must decode to exactly 32 bytes.`,
		);
	}
	return cleaned;
}

function validateCidr(value: string, fieldName: string): string {
	const cleaned = value.trim();
	const slash = cleaned.indexOf("/");
	const ipPart = slash >= 0 ? cleaned.slice(0, slash) : cleaned;
	const family = net.isIP(ipPart);
	if (family === 0) {
		throw new WireGuardConfigError(
			`Invalid CIDR in WireGuard ${fieldName}: '${cleaned}'.`,
		);
	}
	const maxPrefix = family === 4 ? 32 : 128;
	if (slash < 0) {
		return `${cleaned}/${maxPrefix}`;
	}
	const prefixStr = cleaned.slice(slash + 1);
	if (!/^\d+$/.test(prefixStr)) {
		throw new WireGuardConfigError(
			`Invalid CIDR prefix in WireGuard ${fieldName}: '${cleaned}'.`,
		);
	}
	const prefix = Number(prefixStr);
	if (prefix < 0 || prefix > maxPrefix) {
		throw new WireGuardConfigError(
			`CIDR prefix out of range in WireGuard ${fieldName}: '${cleaned}'.`,
		);
	}
	return cleaned;
}

export function splitEndpointHostPort(endpoint: string): [string, number] {
	const cleaned = endpoint.trim();
	if (!cleaned || cleaned.includes("\r") || cleaned.includes("\n")) {
		throw new WireGuardConfigError(
			`Invalid WireGuard Endpoint: '${endpoint}'.`,
		);
	}
	let host: string;
	let portStr: string;
	if (cleaned.startsWith("[")) {
		const sep = cleaned.lastIndexOf("]:");
		if (sep < 0) {
			throw new WireGuardConfigError(
				`Invalid IPv6 WireGuard Endpoint (expected [addr]:port): '${cleaned}'.`,
			);
		}
		host = cleaned.slice(1, sep).trim();
		portStr = cleaned.slice(sep + 2);
	} else {
		const sep = cleaned.lastIndexOf(":");
		if (sep < 0) {
			throw new WireGuardConfigError(
				`WireGuard Endpoint must include host:port, got '${cleaned}'.`,
			);
		}
		host = cleaned.slice(0, sep).trim();
		portStr = cleaned.slice(sep + 1);
		if (host.includes(":")) {
			throw new WireGuardConfigError(
				`IPv6 WireGuard Endpoint must bracket the address: '${cleaned}'.`,
			);
		}
	}
	if (!host) {
		throw new WireGuardConfigError(
			`WireGuard Endpoint is missing a hostname: '${cleaned}'.`,
		);
	}
	if (!/^\d+$/.test(portStr)) {
		throw new WireGuardConfigError(
			`WireGuard Endpoint port must be numeric: '${cleaned}'.`,
		);
	}
	const port = Number(portStr);
	if (port < 1 || port > 65535) {
		throw new WireGuardConfigError(
			`WireGuard Endpoint port out of range (1 to 65535): ${port}.`,
		);
	}
	return [host, port];
}

export function isMasqueProxy(proxy: unknown): boolean {
	if (typeof proxy === "string") {
		const scheme = extractScheme(proxy.trim());
		return scheme !== null && MASQUE_SCHEME_SET.has(scheme);
	}
	if (proxy && typeof proxy === "object" && "server" in proxy) {
		const server = String(
			(proxy as Record<string, unknown>).server ?? "",
		).trim();
		const scheme = extractScheme(server);
		return scheme !== null && MASQUE_SCHEME_SET.has(scheme);
	}
	return false;
}

function isWireGuardConfigData(val: unknown): val is WireGuardConfigData {
	return Boolean(
		val &&
			typeof val === "object" &&
			typeof (val as WireGuardConfigData).privateKey === "string" &&
			Array.isArray((val as WireGuardConfigData).addresses) &&
			Array.isArray((val as WireGuardConfigData).peers) &&
			typeof (val as WireGuardConfigData).isAmneziawg === "boolean",
	);
}

export function isAnyTlsConfigData(val: unknown): val is AnyTlsConfigData {
	return Boolean(
		val &&
			typeof val === "object" &&
			(val as AnyTlsConfigData).type === "anytls" &&
			typeof (val as AnyTlsConfigData).server === "string" &&
			typeof (val as AnyTlsConfigData).port === "number" &&
			typeof (val as AnyTlsConfigData).password === "string",
	);
}

export function isAnyTlsProxy(proxy: unknown): boolean {
	if (isAnyTlsConfigData(proxy)) return true;
	if (typeof proxy === "string") {
		const scheme = extractScheme(proxy.trim());
		return scheme !== null && ANYTLS_SCHEME_SET.has(scheme);
	}
	if (proxy && typeof proxy === "object") {
		const obj = proxy as Record<string, unknown>;
		if (
			String(obj.type ?? "")
				.trim()
				.toLowerCase() === "anytls"
		) {
			return true;
		}
		const server = String(obj.server ?? "").trim();
		const scheme = extractScheme(server);
		return scheme !== null && ANYTLS_SCHEME_SET.has(scheme);
	}
	return false;
}

export function isTunnelProxy(proxy: unknown): boolean {
	if (proxy instanceof WireGuardTunnel) return true;
	if (isWireGuardConfigData(proxy) || isAnyTlsConfigData(proxy)) return true;
	if (isAnyTlsProxy(proxy)) return true;
	if (typeof proxy === "string") {
		const raw = proxy.trim();
		if (!raw) return false;
		const scheme = extractScheme(raw);
		if (scheme !== null && TUNNEL_SCHEME_SET.has(scheme)) return true;
		if (scheme === null && raw.toLowerCase().endsWith(".conf")) {
			try {
				return fs.statSync(raw).isFile();
			} catch {
				return false;
			}
		}
		return false;
	}
	if (proxy && typeof proxy === "object") {
		const obj = proxy as Record<string, unknown>;
		const tType = String(obj.type ?? "")
			.trim()
			.toLowerCase();
		if (
			tType === "wireguard" ||
			tType === "wg" ||
			tType === "awg" ||
			tType === "amneziawg"
		) {
			return true;
		}
		if (
			"wireguard_config" in obj ||
			"wireguardConfig" in obj ||
			"config_path" in obj ||
			"configPath" in obj
		) {
			return true;
		}
		if (
			("private_key" in obj || "privateKey" in obj || "interface" in obj) &&
			("peers" in obj || "peer" in obj)
		) {
			return true;
		}
		const server = String(obj.server ?? "").trim();
		const scheme = server ? extractScheme(server) : null;
		if (scheme !== null && TUNNEL_SCHEME_SET.has(scheme)) return true;
	}
	return false;
}

function parseTunnelUrl(url: string): [string, TunnelRuntimeOptions] {
	const scheme = extractScheme(url);
	if (!scheme || !TUNNEL_SCHEME_SET.has(scheme)) {
		throw new WireGuardConfigError(
			`Unsupported tunnel URL scheme: '${String(scheme)}'.`,
		);
	}
	let rest = url.slice(url.indexOf("://") + 3);
	let queryStr = "";
	const qIdx = rest.indexOf("?");
	if (qIdx >= 0) {
		queryStr = rest.slice(qIdx + 1);
		rest = rest.slice(0, qIdx);
	}
	const hashIdx = queryStr.indexOf("#");
	if (hashIdx >= 0) queryStr = queryStr.slice(0, hashIdx);

	const params = new URLSearchParams(queryStr);
	const opts: TunnelRuntimeOptions = {};
	const backend = params.get("backend");
	if (backend) opts.backend = backend.trim().toLowerCase() as TunnelBackend;
	const bp = params.get("binary_path") ?? params.get("binaryPath");
	if (bp) opts.binaryPath = bp;
	const hcUrl = params.get("healthcheck_url") ?? params.get("healthcheckUrl");
	if (hcUrl) opts.healthcheckUrl = hcUrl;
	if (scheme === "awg" || scheme === "amneziawg") opts.preferAmneziawg = true;

	const inlineCfg = params.get("config");
	if (inlineCfg) {
		return [inlineCfg, opts];
	}

	let rawPath = decodeURIComponent(rest.trim());
	if (/^\/[A-Za-z]:[/\\]/.test(rawPath)) {
		rawPath = rawPath.slice(1);
	}
	if (!rawPath) {
		throw new WireGuardConfigError(
			`Tunnel URL ${scheme}:// is missing a .conf path or ?config= parameter.`,
		);
	}
	return [rawPath, opts];
}

function parseWgIni(text: string): WireGuardConfigData {
	const iface: Record<string, string> = {};
	const peersRaw: Record<string, string>[] = [];
	let currentSection: "interface" | "peer" | "other" | null = null;
	let currentPeer: Record<string, string> | null = null;

	for (const rawLine of text.split(/\r?\n/)) {
		const line = rawLine.trim();
		if (!line || line.startsWith("#") || line.startsWith(";")) continue;
		if (line.startsWith("[") && line.endsWith("]")) {
			const sec = line.slice(1, -1).trim().toLowerCase();
			if (sec === "interface") {
				currentSection = "interface";
				currentPeer = null;
			} else if (sec === "peer") {
				currentSection = "peer";
				currentPeer = {};
				peersRaw.push(currentPeer);
			} else {
				currentSection = "other";
				currentPeer = null;
			}
			continue;
		}
		const eq = line.indexOf("=");
		if (eq < 0) {
			throw new WireGuardConfigError(
				`Malformed WireGuard config line (missing '='): '${line}'.`,
			);
		}
		const kLow = line.slice(0, eq).trim().toLowerCase();
		const vClean = line.slice(eq + 1).trim();
		if (currentSection === "interface") {
			iface[kLow] = vClean;
		} else if (currentSection === "peer" && currentPeer) {
			currentPeer[kLow] = vClean;
		}
	}

	if (Object.keys(iface).length === 0) {
		throw new WireGuardConfigError(
			"WireGuard config is missing an [Interface] section.",
		);
	}
	if (!iface.privatekey) {
		throw new WireGuardConfigError(
			"WireGuard [Interface] is missing PrivateKey.",
		);
	}
	if (!iface.address) {
		throw new WireGuardConfigError("WireGuard [Interface] is missing Address.");
	}
	if (peersRaw.length === 0) {
		throw new WireGuardConfigError(
			"WireGuard config must define at least one [Peer] section.",
		);
	}

	const privateKey = validateWgKey(iface.privatekey, "PrivateKey");
	const addresses = splitCsv(iface.address).map((a) =>
		validateCidr(a, "Address"),
	);
	if (addresses.length === 0) {
		throw new WireGuardConfigError(
			"WireGuard [Interface] Address must list at least one CIDR.",
		);
	}

	const dns: string[] = [];
	if (iface.dns) {
		for (const item of splitCsv(iface.dns)) {
			if (net.isIP(item) === 0) {
				throw new WireGuardConfigError(
					`Invalid WireGuard DNS address: '${item}'.`,
				);
			}
			dns.push(item);
		}
	}

	let mtu: number | undefined;
	if (iface.mtu) {
		if (!/^\d+$/.test(iface.mtu)) {
			throw new WireGuardConfigError(
				`WireGuard MTU must be an integer, got '${iface.mtu}'.`,
			);
		}
		mtu = Number(iface.mtu);
		if (mtu < 576 || mtu > 9000) {
			throw new WireGuardConfigError(
				`WireGuard MTU out of range (576 to 9000): ${mtu}.`,
			);
		}
	}

	const amneziaParams: Record<string, number> = {};
	for (const awgKey of AMNEZIAWG_INTERFACE_KEYS) {
		const rawNum = iface[awgKey];
		if (rawNum !== undefined && rawNum !== "") {
			if (!/^\d+$/.test(rawNum)) {
				throw new WireGuardConfigError(
					`AmneziaWG parameter ${AMNEZIAWG_CANONICAL_NAMES[awgKey]} must be a non-negative integer.`,
				);
			}
			amneziaParams[AMNEZIAWG_CANONICAL_NAMES[awgKey]] = Number(rawNum);
		}
	}
	if (
		"Jmin" in amneziaParams &&
		"Jmax" in amneziaParams &&
		amneziaParams.Jmin > amneziaParams.Jmax
	) {
		throw new WireGuardConfigError(
			"AmneziaWG Jmin must be less than or equal to Jmax.",
		);
	}

	const peers: WireGuardPeer[] = [];
	for (let i = 0; i < peersRaw.length; i++) {
		const p = peersRaw[i];
		if (!p.publickey) {
			throw new WireGuardConfigError(
				`WireGuard [Peer] #${i + 1} is missing PublicKey.`,
			);
		}
		if (!p.endpoint) {
			throw new WireGuardConfigError(
				`WireGuard [Peer] #${i + 1} is missing Endpoint.`,
			);
		}
		const publicKey = validateWgKey(p.publickey, `Peer #${i + 1} PublicKey`);
		const endpoint = p.endpoint.trim();
		splitEndpointHostPort(endpoint);
		const presharedKey = p.presharedkey
			? validateWgKey(p.presharedkey, `Peer #${i + 1} PresharedKey`)
			: undefined;
		const allowedRaw = p.allowedips
			? splitCsv(p.allowedips)
			: [...DEFAULT_WG_ALLOWED_IPS];
		const allowedIps = allowedRaw.map((a) =>
			validateCidr(a, `Peer #${i + 1} AllowedIPs`),
		);
		let persistentKeepalive: number | undefined;
		if (p.persistentkeepalive) {
			if (!/^\d+$/.test(p.persistentkeepalive)) {
				throw new WireGuardConfigError(
					`WireGuard Peer #${i + 1} PersistentKeepalive must be an integer.`,
				);
			}
			persistentKeepalive = Number(p.persistentkeepalive);
			if (persistentKeepalive < 0 || persistentKeepalive > 65535) {
				throw new WireGuardConfigError(
					`WireGuard Peer #${i + 1} PersistentKeepalive out of range (0 to 65535): ${persistentKeepalive}.`,
				);
			}
		}
		peers.push({
			publicKey,
			endpoint,
			allowedIps,
			...(presharedKey ? { presharedKey } : {}),
			...(persistentKeepalive !== undefined ? { persistentKeepalive } : {}),
		});
	}

	return {
		privateKey,
		addresses,
		peers,
		dns,
		...(mtu !== undefined ? { mtu } : {}),
		amneziaParams,
		isAmneziawg: Object.keys(amneziaParams).length > 0,
	};
}

function parseWgMapping(data: WireGuardConfigInputObject): WireGuardConfigData {
	const cfgPath = data.configPath ?? data.config_path;
	if (cfgPath) {
		return parseWireGuardConfig(String(cfgPath));
	}
	const wgCfg = data.wireguardConfig ?? data.wireguard_config;
	if (wgCfg) {
		return parseWireGuardConfig(wgCfg);
	}
	if (data.config !== undefined) {
		return parseWireGuardConfig(data.config);
	}
	if (typeof data.server === "string") {
		const scheme = extractScheme(data.server.trim());
		if (scheme && TUNNEL_SCHEME_SET.has(scheme)) {
			const [target] = parseTunnelUrl(data.server.trim());
			return parseWireGuardConfig(target);
		}
	}

	const ifaceSource =
		data.interface && typeof data.interface === "object"
			? data.interface
			: (data as Record<string, unknown>);
	const iface: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(ifaceSource)) {
		iface[k.toLowerCase()] = v;
	}

	const priv = String(iface.private_key ?? iface.privatekey ?? "");
	if (!priv) {
		throw new WireGuardConfigError(
			"WireGuard config object is missing privateKey / private_key.",
		);
	}
	const addrRaw = iface.addresses ?? iface.address;
	const addrList =
		typeof addrRaw === "string"
			? splitCsv(addrRaw)
			: Array.isArray(addrRaw)
				? addrRaw.map((a) => String(a).trim()).filter(Boolean)
				: [];
	if (addrList.length === 0) {
		throw new WireGuardConfigError(
			"WireGuard config object is missing address / addresses.",
		);
	}

	const dnsRaw = iface.dns;
	const dnsList =
		typeof dnsRaw === "string"
			? splitCsv(dnsRaw)
			: Array.isArray(dnsRaw)
				? dnsRaw.map((d) => String(d).trim()).filter(Boolean)
				: [];

	const peersIn =
		data.peers ??
		(data.peer && typeof data.peer === "object" ? [data.peer] : []);
	if (!Array.isArray(peersIn) || peersIn.length === 0) {
		throw new WireGuardConfigError(
			"WireGuard config object must define at least one peer.",
		);
	}

	const lines = [
		"[Interface]",
		`PrivateKey = ${priv}`,
		`Address = ${addrList.join(", ")}`,
	];
	if (dnsList.length > 0) lines.push(`DNS = ${dnsList.join(", ")}`);
	if (iface.mtu !== undefined && iface.mtu !== null) {
		lines.push(`MTU = ${String(iface.mtu)}`);
	}
	const awgSrc: Record<string, unknown> = { ...iface };
	const awgSub = iface.amnezia_params ?? iface.amneziaparams;
	if (awgSub && typeof awgSub === "object") {
		for (const [k, v] of Object.entries(awgSub as Record<string, unknown>)) {
			awgSrc[k.toLowerCase()] = v;
		}
	}
	for (const awgKey of AMNEZIAWG_INTERFACE_KEYS) {
		if (awgSrc[awgKey] !== undefined && awgSrc[awgKey] !== null) {
			lines.push(
				`${AMNEZIAWG_CANONICAL_NAMES[awgKey]} = ${String(awgSrc[awgKey])}`,
			);
		}
	}

	for (const peer of peersIn) {
		if (!peer || typeof peer !== "object") {
			throw new WireGuardConfigError(
				"Each WireGuard peer entry must be an object.",
			);
		}
		const pNorm: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(peer)) {
			pNorm[k.toLowerCase()] = v;
		}
		lines.push("", "[Peer]");
		const pub = pNorm.public_key ?? pNorm.publickey;
		if (pub) lines.push(`PublicKey = ${String(pub)}`);
		const psk = pNorm.preshared_key ?? pNorm.presharedkey;
		if (psk) lines.push(`PresharedKey = ${String(psk)}`);
		if (pNorm.endpoint) lines.push(`Endpoint = ${String(pNorm.endpoint)}`);
		const allowed = pNorm.allowed_ips ?? pNorm.allowedips;
		if (typeof allowed === "string" && allowed.trim()) {
			lines.push(`AllowedIPs = ${allowed}`);
		} else if (Array.isArray(allowed)) {
			lines.push(
				`AllowedIPs = ${allowed
					.map((x) => String(x).trim())
					.filter(Boolean)
					.join(", ")}`,
			);
		}
		const ka = pNorm.persistent_keepalive ?? pNorm.persistentkeepalive;
		if (ka !== undefined && ka !== null) {
			lines.push(`PersistentKeepalive = ${String(ka)}`);
		}
	}
	return parseWgIni(lines.join("\n"));
}

export function parseWireGuardConfig(
	source: WireGuardConfigInput,
): WireGuardConfigData {
	if (isWireGuardConfigData(source)) {
		return source;
	}
	if (typeof source === "string") {
		const stripped = source.trim();
		if (!stripped) {
			throw new WireGuardConfigError("WireGuard config is empty.");
		}
		const scheme = extractScheme(stripped);
		if (scheme && TUNNEL_SCHEME_SET.has(scheme)) {
			const [target] = parseTunnelUrl(stripped);
			return parseWireGuardConfig(target);
		}
		if (stripped.toLowerCase().includes("[interface]")) {
			return parseWgIni(stripped);
		}
		if (fs.existsSync(stripped) && fs.statSync(stripped).isFile()) {
			return parseWgIni(fs.readFileSync(stripped, "utf8"));
		}
		throw new WireGuardConfigError(
			`WireGuard config string is neither INI text containing [Interface] nor an existing file: '${stripped}'.`,
		);
	}
	if (isAnyTlsConfigData(source)) {
		throw new WireGuardConfigError(
			"Expected a WireGuard configuration, got an AnyTlsConfigData object.",
		);
	}
	if (source && typeof source === "object") {
		return parseWgMapping(source);
	}
	throw new TypeError(`Unsupported WireGuard config type: ${typeof source}.`);
}

export function redactWireGuardConfig(
	cfg: WireGuardConfigData,
): Record<string, unknown> {
	return {
		private_key: "[REDACTED]",
		addresses: [...cfg.addresses],
		peers: cfg.peers.map((p) => ({
			public_key: p.publicKey,
			endpoint: p.endpoint,
			allowed_ips: [...p.allowedIps],
			...(p.presharedKey ? { preshared_key: "[REDACTED]" } : {}),
			...(p.persistentKeepalive !== undefined
				? { persistent_keepalive: p.persistentKeepalive }
				: {}),
		})),
		is_amneziawg: cfg.isAmneziawg,
		...(cfg.dns.length ? { dns: [...cfg.dns] } : {}),
		...(cfg.mtu !== undefined ? { mtu: cfg.mtu } : {}),
		...(Object.keys(cfg.amneziaParams).length
			? { amnezia_params: { ...cfg.amneziaParams } }
			: {}),
	};
}

export function isAmneziawgConfig(cfg: WireGuardConfigInput): boolean {
	return parseWireGuardConfig(cfg).isAmneziawg;
}

function parseBoolFlag(raw: unknown, fieldName: string): boolean {
	if (typeof raw === "boolean") return raw;
	const text = String(raw ?? "")
		.trim()
		.toLowerCase();
	if (text === "1" || text === "true" || text === "yes" || text === "on") {
		return true;
	}
	if (
		text === "0" ||
		text === "false" ||
		text === "no" ||
		text === "off" ||
		text === ""
	) {
		return false;
	}
	throw new WireGuardConfigError(
		`Invalid boolean value for AnyTLS ${fieldName}: '${String(raw)}'.`,
	);
}

function parsePositiveInt(
	raw: unknown,
	fieldName: string,
	allowZero = false,
): number {
	const text = String(raw ?? "").trim();
	if (!/^\d+$/.test(text)) {
		throw new WireGuardConfigError(
			`AnyTLS ${fieldName} must be an integer, got '${String(raw)}'.`,
		);
	}
	const val = Number(text);
	if (val < (allowZero ? 0 : 1)) {
		throw new WireGuardConfigError(`AnyTLS ${fieldName} out of range: ${val}.`);
	}
	return val;
}

function defaultAnyTlsSni(server: string): string | undefined {
	return net.isIP(server.replace(/^\[|\]$/g, "")) === 0 ? server : undefined;
}

export function redactAnyTlsConfig(
	cfg: AnyTlsConfigData,
): Record<string, unknown> {
	return {
		type: "anytls",
		server: cfg.server,
		port: cfg.port,
		password: "[REDACTED]",
		insecure: cfg.insecure,
		min_idle_session: cfg.minIdleSession,
		idle_session_check_interval: cfg.idleSessionCheckInterval,
		idle_session_timeout: cfg.idleSessionTimeout,
		udp: cfg.udp,
		...(cfg.sni ? { sni: cfg.sni } : {}),
		...(cfg.alpn.length ? { alpn: [...cfg.alpn] } : {}),
		...(cfg.clientFingerprint
			? { client_fingerprint: cfg.clientFingerprint }
			: {}),
	};
}

export function parseAnyTlsConfig(
	source: AnyTlsConfigInput,
): [AnyTlsConfigData, TunnelRuntimeOptions] {
	if (isAnyTlsConfigData(source)) {
		return [source, {}];
	}
	const opts: TunnelRuntimeOptions = {};
	if (source && typeof source === "object") {
		const obj = source as Record<string, unknown>;
		if (obj.backend) opts.backend = obj.backend as TunnelBackend;
		const bp = obj.binaryPath ?? obj.binary_path;
		if (bp) opts.binaryPath = String(bp);
		const hcTo = obj.healthcheckTimeout ?? obj.healthcheck_timeout;
		if (hcTo !== undefined) opts.healthcheckTimeout = Number(hcTo);
		const hcUrl = obj.healthcheckUrl ?? obj.healthcheck_url;
		if (hcUrl) opts.healthcheckUrl = String(hcUrl);
		const rawServer = String(obj.server ?? "").trim();
		const serverScheme = extractScheme(rawServer);
		if (serverScheme && ANYTLS_SCHEME_SET.has(serverScheme)) {
			const [cfg, urlOpts] = parseAnyTlsConfig(rawServer);
			return [cfg, { ...urlOpts, ...opts }];
		}
		const server = assertNoNewlines(
			rawServer.replace(/^\[|\]$/g, ""),
			"AnyTLS server",
		);
		if (!server) {
			throw new WireGuardConfigError("AnyTLS mapping is missing server.");
		}
		const port = parsePositiveInt(obj.port ?? 443, "port");
		if (port > 65535) {
			throw new WireGuardConfigError(
				`AnyTLS port out of range (1 to 65535): ${port}.`,
			);
		}
		const password = assertNoNewlines(
			String(obj.password ?? ""),
			"AnyTLS password",
		);
		if (!password) {
			throw new WireGuardConfigError("AnyTLS mapping is missing password.");
		}
		const sniRaw = obj.sni;
		const sni = sniRaw
			? assertNoNewlines(String(sniRaw).trim(), "AnyTLS sni")
			: defaultAnyTlsSni(server);
		const insRaw =
			obj.insecure ?? obj.skipCertVerify ?? obj["skip-cert-verify"] ?? false;
		const insecure = parseBoolFlag(insRaw, "insecure");
		const alpnRaw = obj.alpn;
		const alpn =
			typeof alpnRaw === "string"
				? splitCsv(alpnRaw).map((a) => assertNoNewlines(a, "AnyTLS alpn"))
				: Array.isArray(alpnRaw)
					? alpnRaw
							.map((a) => assertNoNewlines(String(a).trim(), "AnyTLS alpn"))
							.filter(Boolean)
					: [];
		const fpRaw =
			obj.clientFingerprint ??
			obj.client_fingerprint ??
			obj["client-fingerprint"] ??
			obj.fp;
		const clientFingerprint =
			fpRaw === undefined
				? "chrome"
				: String(fpRaw).trim()
					? assertNoNewlines(String(fpRaw).trim(), "AnyTLS clientFingerprint")
					: undefined;
		const minIdleSession = parsePositiveInt(
			obj.minIdleSession ?? obj.min_idle_session ?? 2,
			"minIdleSession",
			true,
		);
		const idleSessionCheckInterval = parsePositiveInt(
			obj.idleSessionCheckInterval ?? obj.idle_session_check_interval ?? 30,
			"idleSessionCheckInterval",
		);
		const idleSessionTimeout = parsePositiveInt(
			obj.idleSessionTimeout ?? obj.idle_session_timeout ?? 60,
			"idleSessionTimeout",
		);
		const udp = parseBoolFlag(obj.udp ?? false, "udp");
		return [
			{
				type: "anytls",
				server,
				port,
				password,
				...(sni ? { sni } : {}),
				insecure,
				alpn,
				...(clientFingerprint ? { clientFingerprint } : {}),
				minIdleSession,
				idleSessionCheckInterval,
				idleSessionTimeout,
				udp,
				isAmneziawg: false,
			},
			opts,
		];
	}
	if (typeof source !== "string") {
		throw new TypeError(`Unsupported AnyTLS config type: ${typeof source}.`);
	}
	const raw = source.trim();
	const scheme = extractScheme(raw);
	if (!scheme || !ANYTLS_SCHEME_SET.has(scheme)) {
		throw new WireGuardConfigError(`Expected an anytls:// URL, got '${raw}'.`);
	}
	let parsed: URL;
	try {
		parsed = new URL(raw);
	} catch (err) {
		throw new WireGuardConfigError(
			`Invalid AnyTLS URL: ${err instanceof Error ? err.message : String(err)}.`,
		);
	}
	const server = assertNoNewlines(
		parsed.hostname.replace(/^\[|\]$/g, ""),
		"AnyTLS server",
	);
	if (!server) {
		throw new WireGuardConfigError("AnyTLS URL is missing a server hostname.");
	}
	const port = parsed.port ? parsePositiveInt(parsed.port, "port") : 443;
	if (port < 1 || port > 65535) {
		throw new WireGuardConfigError(
			`AnyTLS port out of range (1 to 65535): ${port}.`,
		);
	}
	let decodedUser = "";
	let decodedPass = "";
	try {
		decodedUser = decodeURIComponent(parsed.username);
		decodedPass = parsed.password ? decodeURIComponent(parsed.password) : "";
	} catch {
		decodedUser = parsed.username;
		decodedPass = parsed.password;
	}
	const rawPw = decodedPass
		? decodedUser
			? `${decodedUser}:${decodedPass}`
			: decodedPass
		: decodedUser;
	const password = assertNoNewlines(rawPw, "AnyTLS password");
	if (!password) {
		throw new WireGuardConfigError(
			"AnyTLS URL is missing a password in userinfo (anytls://password@host:port).",
		);
	}
	const qs = parsed.searchParams;
	const backend = qs.get("backend")?.trim().toLowerCase();
	if (backend) opts.backend = backend as TunnelBackend;
	const bp = qs.get("binary_path") ?? qs.get("binaryPath");
	if (bp) opts.binaryPath = bp;
	const hcUrl = qs.get("healthcheck_url") ?? qs.get("healthcheckUrl");
	if (hcUrl) opts.healthcheckUrl = hcUrl;
	const sniParam = qs.get("sni")?.trim();
	const sni = sniParam
		? assertNoNewlines(sniParam, "AnyTLS sni")
		: defaultAnyTlsSni(server);
	const insParam =
		qs.get("insecure") ??
		qs.get("skip-cert-verify") ??
		qs.get("skip_cert_verify");
	const insecure =
		insParam !== null ? parseBoolFlag(insParam, "insecure") : false;
	const alpnParam = qs.get("alpn");
	const alpn = alpnParam
		? splitCsv(alpnParam).map((a) => assertNoNewlines(a, "AnyTLS alpn"))
		: [];
	const fpParam =
		qs.get("client_fingerprint") ?? qs.get("client-fingerprint") ?? qs.get("fp");
	const clientFingerprint =
		fpParam === null
			? "chrome"
			: fpParam.trim()
				? assertNoNewlines(fpParam.trim(), "AnyTLS clientFingerprint")
				: undefined;
	const minIdleSession =
		qs.get("min_idle_session") !== null
			? parsePositiveInt(qs.get("min_idle_session"), "min_idle_session", true)
			: 2;
	const idleSessionCheckInterval =
		qs.get("idle_session_check_interval") !== null
			? parsePositiveInt(
					qs.get("idle_session_check_interval"),
					"idle_session_check_interval",
				)
			: 30;
	const idleSessionTimeout =
		qs.get("idle_session_timeout") !== null
			? parsePositiveInt(
					qs.get("idle_session_timeout"),
					"idle_session_timeout",
				)
			: 60;
	const udp = qs.get("udp") !== null ? parseBoolFlag(qs.get("udp"), "udp") : false;
	return [
		{
			type: "anytls",
			server,
			port,
			password,
			...(sni ? { sni } : {}),
			insecure,
			alpn,
			...(clientFingerprint ? { clientFingerprint } : {}),
			minIdleSession,
			idleSessionCheckInterval,
			idleSessionTimeout,
			udp,
			isAmneziawg: false,
		},
		opts,
	];
}

export function extractTunnelSpec(
	proxy: unknown,
): [TunnelConfigData, TunnelRuntimeOptions] {
	if (isAnyTlsProxy(proxy)) {
		return parseAnyTlsConfig(proxy as AnyTlsConfigInput);
	}
	if (typeof proxy === "string") {
		const trimmed = proxy.trim();
		const scheme = extractScheme(trimmed);
		if (scheme && TUNNEL_SCHEME_SET.has(scheme)) {
			const [target, urlOpts] = parseTunnelUrl(trimmed);
			return [parseWireGuardConfig(target), urlOpts];
		}
		return [parseWireGuardConfig(trimmed), {}];
	}
	if (proxy && typeof proxy === "object") {
		const obj = proxy as WireGuardConfigInputObject;
		const opts: TunnelRuntimeOptions = {};
		if (obj.backend) opts.backend = obj.backend;
		const bp = obj.binaryPath ?? obj.binary_path;
		if (bp) opts.binaryPath = String(bp);
		const hcTo = obj.healthcheckTimeout ?? obj.healthcheck_timeout;
		if (hcTo !== undefined) opts.healthcheckTimeout = Number(hcTo);
		const hcUrl = obj.healthcheckUrl ?? obj.healthcheck_url;
		if (hcUrl) opts.healthcheckUrl = String(hcUrl);
		const server = String(obj.server ?? "").trim();
		if (server) {
			const scheme = extractScheme(server);
			if (scheme && TUNNEL_SCHEME_SET.has(scheme)) {
				const [target, urlOpts] = parseTunnelUrl(server);
				return [parseWireGuardConfig(target), { ...urlOpts, ...opts }];
			}
		}
		return [parseWgMapping(obj), opts];
	}
	return [parseWireGuardConfig(proxy as WireGuardConfigInput), {}];
}

export interface RenderTunnelConfigOptions {
	bindHost?: string;
	bind_host?: string;
	bindPort?: number;
	bind_port?: number;
	username: string;
	password: string;
}

function resolveRenderArgs(opts: RenderTunnelConfigOptions): {
	bindHost: string;
	bindPort: number;
	username: string;
	password: string;
} {
	const bindHost = opts.bindHost ?? opts.bind_host ?? "127.0.0.1";
	const bindPort = opts.bindPort ?? opts.bind_port;
	if (!Number.isInteger(bindPort) || (bindPort as number) <= 0) {
		throw new WireGuardConfigError("bindPort must be a positive integer.");
	}
	return {
		bindHost,
		bindPort: bindPort as number,
		username: assertNoNewlines(opts.username, "SOCKS5 username"),
		password: assertNoNewlines(opts.password, "SOCKS5 password"),
	};
}

export function renderWireproxyConfig(
	cfg: WireGuardConfigData,
	opts: RenderTunnelConfigOptions,
): string {
	const { bindHost, bindPort, username, password } = resolveRenderArgs(opts);
	const lines = [
		"[Interface]",
		`PrivateKey = ${cfg.privateKey}`,
		`Address = ${cfg.addresses.join(", ")}`,
	];
	if (cfg.dns.length) lines.push(`DNS = ${cfg.dns.join(", ")}`);
	if (cfg.mtu !== undefined) lines.push(`MTU = ${cfg.mtu}`);
	for (const key of [
		"Jc",
		"Jmin",
		"Jmax",
		"S1",
		"S2",
		"H1",
		"H2",
		"H3",
		"H4",
	]) {
		if (key in cfg.amneziaParams) {
			lines.push(`${key} = ${cfg.amneziaParams[key]}`);
		}
	}
	for (const peer of cfg.peers) {
		lines.push("", "[Peer]", `PublicKey = ${peer.publicKey}`);
		if (peer.presharedKey) lines.push(`PresharedKey = ${peer.presharedKey}`);
		lines.push(
			`Endpoint = ${peer.endpoint}`,
			`AllowedIPs = ${peer.allowedIps.join(", ")}`,
		);
		if (peer.persistentKeepalive !== undefined) {
			lines.push(`PersistentKeepalive = ${peer.persistentKeepalive}`);
		}
	}
	const bindAddr = bindHost.includes(":")
		? `[${bindHost}]:${bindPort}`
		: `${bindHost}:${bindPort}`;
	lines.push(
		"",
		"[Socks5]",
		`BindAddress = ${bindAddr}`,
		`Username = ${username}`,
		`Password = ${password}`,
		"",
	);
	return lines.join("\n");
}

export function renderSingboxWireguardConfig(
	cfg: WireGuardConfigData,
	opts: RenderTunnelConfigOptions,
): string {
	const { bindHost, bindPort, username, password } = resolveRenderArgs(opts);
	const primary = cfg.peers[0];
	const [host, port] = splitEndpointHostPort(primary.endpoint);
	const wgOut: Record<string, unknown> = {
		type: "wireguard",
		tag: "wg-out",
		server: host,
		server_port: port,
		local_address: [...cfg.addresses],
		private_key: cfg.privateKey,
		peer_public_key: primary.publicKey,
	};
	if (cfg.mtu !== undefined) wgOut.mtu = cfg.mtu;
	if (primary.presharedKey) wgOut.pre_shared_key = primary.presharedKey;
	if (cfg.peers.length > 1) {
		wgOut.peers = cfg.peers.map((peer) => {
			const [pHost, pPort] = splitEndpointHostPort(peer.endpoint);
			return {
				server: pHost,
				server_port: pPort,
				public_key: peer.publicKey,
				allowed_ips: [...peer.allowedIps],
				...(peer.presharedKey ? { pre_shared_key: peer.presharedKey } : {}),
			};
		});
	}
	const payload = {
		log: { level: "error" },
		dns: {
			servers: [
				{
					tag: "wg-dns",
					address: cfg.dns[0] ?? "1.1.1.1",
					detour: "wg-out",
				},
			],
		},
		inbounds: [
			{
				type: "socks",
				tag: "socks-in",
				listen: bindHost,
				listen_port: bindPort,
				users: [{ username, password }],
			},
		],
		outbounds: [wgOut],
		route: { final: "wg-out" },
	};
	return `${JSON.stringify(payload, null, 2)}\n`;
}

export function renderXrayWireguardConfig(
	cfg: WireGuardConfigData,
	opts: RenderTunnelConfigOptions,
): string {
	const { bindHost, bindPort, username, password } = resolveRenderArgs(opts);
	const wgSettings: Record<string, unknown> = {
		secretKey: cfg.privateKey,
		address: [...cfg.addresses],
		peers: cfg.peers.map((peer) => ({
			publicKey: peer.publicKey,
			endpoint: peer.endpoint,
			allowedIPs: [...peer.allowedIps],
			...(peer.presharedKey ? { preSharedKey: peer.presharedKey } : {}),
			...(peer.persistentKeepalive !== undefined
				? { keepAlive: peer.persistentKeepalive }
				: {}),
		})),
	};
	if (cfg.mtu !== undefined) wgSettings.mtu = cfg.mtu;
	const payload = {
		log: { loglevel: "error" },
		inbounds: [
			{
				tag: "socks-in",
				protocol: "socks",
				listen: bindHost,
				port: bindPort,
				settings: {
					auth: "password",
					accounts: [{ user: username, pass: password }],
					udp: true,
				},
			},
		],
		outbounds: [
			{
				tag: "wg-out",
				protocol: "wireguard",
				settings: wgSettings,
			},
		],
	};
	return `${JSON.stringify(payload, null, 2)}\n`;
}

export function renderMihomoWireguardConfig(
	cfg: WireGuardConfigData,
	opts: RenderTunnelConfigOptions,
): string {
	const { bindHost, bindPort, username, password } = resolveRenderArgs(opts);
	const primary = cfg.peers[0];
	const [host, port] = splitEndpointHostPort(primary.endpoint);
	const ipv4Addr = cfg.addresses
		.find((a) => !a.includes(":"))
		?.split("/", 1)[0];
	const ipv6Addr = cfg.addresses.find((a) => a.includes(":"))?.split("/", 1)[0];

	const proxyEntry: Record<string, unknown> = {
		name: "wg-0",
		type: "wireguard",
		server: host,
		port,
		"private-key": cfg.privateKey,
		"public-key": primary.publicKey,
		"allowed-ips": [...primary.allowedIps],
		udp: true,
		"remote-dns-resolve": true,
	};
	if (ipv4Addr) proxyEntry.ip = ipv4Addr;
	if (ipv6Addr) proxyEntry.ipv6 = ipv6Addr;
	if (primary.presharedKey) proxyEntry["pre-shared-key"] = primary.presharedKey;
	if (cfg.mtu !== undefined) proxyEntry.mtu = cfg.mtu;
	if (cfg.dns.length) proxyEntry.dns = [...cfg.dns];
	if (Object.keys(cfg.amneziaParams).length) {
		const awgOpt: Record<string, number> = {};
		for (const [k, v] of Object.entries(cfg.amneziaParams)) {
			awgOpt[k.toLowerCase()] = v;
		}
		proxyEntry["amnezia-wg-option"] = awgOpt;
	}

	return [
		`bind-address: ${JSON.stringify(bindHost)}`,
		`socks-port: ${bindPort}`,
		"allow-lan: false",
		"mode: rule",
		"log-level: error",
		`authentication: [${JSON.stringify(`${username}:${password}`)}]`,
		"proxies:",
		`  - ${JSON.stringify(proxyEntry)}`,
		"rules:",
		'  - "MATCH,wg-0"',
		"",
	].join("\n");
}

export function renderSingboxAnyTlsConfig(
	cfg: AnyTlsConfigData,
	opts: RenderTunnelConfigOptions,
): string {
	const { bindHost, bindPort, username, password } = resolveRenderArgs(opts);
	const tlsCfg: Record<string, unknown> = {
		enabled: true,
		insecure: Boolean(cfg.insecure),
	};
	if (cfg.sni) tlsCfg.server_name = cfg.sni;
	if (cfg.alpn.length) tlsCfg.alpn = [...cfg.alpn];
	if (cfg.clientFingerprint) {
		tlsCfg.utls = { enabled: true, fingerprint: cfg.clientFingerprint };
	}
	const routeCfg: Record<string, unknown> = { final: "anytls-out" };
	if (!cfg.udp) {
		routeCfg.rules = [{ network: "udp", action: "reject" }];
	}
	const payload = {
		log: { level: "error" },
		inbounds: [
			{
				type: "socks",
				tag: "socks-in",
				listen: bindHost,
				listen_port: bindPort,
				users: [{ username, password }],
			},
		],
		outbounds: [
			{
				type: "anytls",
				tag: "anytls-out",
				server: cfg.server,
				server_port: cfg.port,
				password: cfg.password,
				min_idle_session: cfg.minIdleSession,
				idle_session_check_interval: `${cfg.idleSessionCheckInterval}s`,
				idle_session_timeout: `${cfg.idleSessionTimeout}s`,
				tls: tlsCfg,
			},
		],
		route: routeCfg,
	};
	return `${JSON.stringify(payload, null, 2)}\n`;
}

export function renderMihomoAnyTlsConfig(
	cfg: AnyTlsConfigData,
	opts: RenderTunnelConfigOptions,
): string {
	const { bindHost, bindPort, username, password } = resolveRenderArgs(opts);
	const proxyEntry: Record<string, unknown> = {
		name: "anytls-0",
		type: "anytls",
		server: cfg.server,
		port: cfg.port,
		password: cfg.password,
		"skip-cert-verify": Boolean(cfg.insecure),
		udp: Boolean(cfg.udp),
		"idle-session-check-interval": cfg.idleSessionCheckInterval,
		"idle-session-timeout": cfg.idleSessionTimeout,
	};
	if (cfg.sni) proxyEntry.sni = cfg.sni;
	if (cfg.alpn.length) proxyEntry.alpn = [...cfg.alpn];
	if (cfg.clientFingerprint) {
		proxyEntry["client-fingerprint"] = cfg.clientFingerprint;
	}
	return [
		`bind-address: ${JSON.stringify(bindHost)}`,
		`socks-port: ${bindPort}`,
		"allow-lan: false",
		"mode: rule",
		"log-level: error",
		`authentication: [${JSON.stringify(`${username}:${password}`)}]`,
		"proxies:",
		`  - ${JSON.stringify(proxyEntry)}`,
		"rules:",
		'  - "MATCH,anytls-0"',
		"",
	].join("\n");
}

function whichTunnelBinary(candidate: string): string | null {
	const suffixes = process.platform === "win32" ? [".exe", ""] : [""];
	const cacheDir = path.join(INSTALL_DIR, "tunnels");
	for (const suffix of suffixes) {
		const bundled = path.join(cacheDir, `${candidate}${suffix}`);
		if (fs.existsSync(bundled) && fs.statSync(bundled).isFile()) {
			return bundled;
		}
	}
	const pathEnv = process.env.PATH ?? "";
	for (const dir of pathEnv.split(path.delimiter)) {
		if (!dir) continue;
		for (const suffix of suffixes) {
			const full = path.join(dir, `${candidate}${suffix}`);
			try {
				if (fs.existsSync(full) && fs.statSync(full).isFile()) {
					return full;
				}
			} catch {
				// Skip unreadable PATH entry.
			}
		}
	}
	return null;
}

function inferBackendFromPath(binPath: string, amneziawg: boolean): string {
	const stem = path.basename(binPath, path.extname(binPath)).toLowerCase();
	if (stem.includes("sing-box") || stem.includes("singbox")) return "sing-box";
	if (stem.includes("xray")) return "xray";
	if (stem.includes("mihomo") || stem.includes("clash")) return "mihomo";
	if (stem.includes("awg")) return "amneziawg";
	return amneziawg ? "amneziawg" : "wireproxy";
}

export function findTunnelBinary(
	backend: TunnelBackend | string = "auto",
	options: {
		binaryPath?: string;
		binary_path?: string;
		amneziawg?: boolean;
		anytls?: boolean;
	} = {},
): [string, string] {
	const req = String(backend || "auto")
		.trim()
		.toLowerCase();
	if (!TUNNEL_BACKEND_SET.has(req)) {
		throw new ValueError(
			`Unsupported tunnel backend '${String(backend)}'; expected one of ${TUNNEL_BACKENDS.join(", ")}.`,
		);
	}
	const anytls = Boolean(options.anytls);
	if (anytls && req !== "auto" && req !== "sing-box" && req !== "mihomo") {
		throw new ValueError(
			`AnyTLS requires backend 'auto', 'sing-box', or 'mihomo', got '${String(backend)}'.`,
		);
	}
	const amneziawg = Boolean(options.amneziawg);
	const explicitPath = options.binaryPath ?? options.binary_path;
	if (explicitPath) {
		if (!fs.existsSync(explicitPath) || !fs.statSync(explicitPath).isFile()) {
			throw new TunnelBinaryNotFoundError(
				`Specified tunnel binary does not exist: ${explicitPath}.`,
			);
		}
		const resolved =
			req === "auto" ? inferBackendFromPath(explicitPath, amneziawg) : req;
		if (anytls && resolved !== "sing-box" && resolved !== "mihomo") {
			throw new ValueError(
				`AnyTLS requires a 'sing-box' or 'mihomo' binary, got '${resolved}' (${explicitPath}).`,
			);
		}
		return [resolved, explicitPath];
	}

	const searchOrder =
		req === "auto"
			? anytls
				? ["sing-box", "mihomo"]
				: amneziawg
					? ["amneziawg", "mihomo"]
					: ["wireproxy", "sing-box", "xray", "mihomo"]
			: [req];

	for (const name of searchOrder) {
		const envVar = BACKEND_ENV_VARS[name];
		if (envVar) {
			const envVal = (process.env[envVar] ?? "").trim();
			if (envVal && fs.existsSync(envVal) && fs.statSync(envVal).isFile()) {
				const resolved =
					name === "amneziawg" ? inferBackendFromPath(envVal, amneziawg) : name;
				return [resolved, envVal];
			}
		}
		for (const candidate of BACKEND_CANDIDATES[name] ?? []) {
			const found = whichTunnelBinary(candidate);
			if (found) {
				const resolved =
					candidate === "mihomo" || candidate === "clash-meta"
						? "mihomo"
						: name;
				return [resolved, found];
			}
		}
	}

	if (anytls) {
		throw new TunnelBinaryNotFoundError(
			"AnyTLS proxy detected, but no AnyTLS-capable binary (sing-box or mihomo) was found. " +
				"Install one on PATH, pass binaryPath, or set CRIMSON_SINGBOX_PATH / CRIMSON_MIHOMO_PATH.",
		);
	}
	if (amneziawg) {
		throw new TunnelBinaryNotFoundError(
			"AmneziaWG config detected, but no AmneziaWG-capable userspace tunnel binary " +
				"(wireproxy-awg, awgproxy, or mihomo) was found. Install one on PATH, pass binaryPath, " +
				"or set CRIMSON_AWG_PATH / CRIMSON_MIHOMO_PATH.",
		);
	}
	throw new TunnelBinaryNotFoundError(
		`No userspace WireGuard tunnel binary found for backend='${req}'. ` +
			"Install wireproxy (recommended), sing-box, xray, or mihomo on PATH, " +
			"pass binaryPath, or set CRIMSON_WIREPROXY_PATH / CRIMSON_SINGBOX_PATH.",
	);
}

function assertLoopbackHost(bindHost: string): string {
	const clean = bindHost
		.trim()
		.replace(/^\[|\]$/g, "")
		.toLowerCase();
	if (LOOPBACK_HOSTS.has(clean)) return clean;
	if (net.isIP(clean) === 4 && clean.startsWith("127.")) return clean;
	throw new ValueError(
		`Managed tunnel bindHost must be loopback (127.0.0.1 / ::1), got '${bindHost}'.`,
	);
}

function allocateLoopbackPort(bindHost: string): Promise<number> {
	return new Promise((resolve, reject) => {
		const srv = net.createServer();
		srv.once("error", reject);
		srv.listen(0, bindHost, () => {
			const addr = srv.address();
			const port = addr && typeof addr === "object" ? addr.port : 0;
			srv.close((err) => {
				if (err) reject(err);
				else if (!port)
					reject(new TunnelError("Failed to allocate loopback port."));
				else resolve(port);
			});
		});
	});
}

export function verifyLocalSocks5Auth(
	host: string,
	port: number,
	username: string,
	password: string,
	timeoutSec = 1.0,
): Promise<boolean> {
	const uBytes = Buffer.from(username, "utf8");
	const pBytes = Buffer.from(password, "utf8");
	const timeoutMs = Math.max(50, Math.round(timeoutSec * 1000));
	return new Promise((resolve) => {
		let settled = false;
		let stage: "greeting" | "auth" = "greeting";
		let buf = Buffer.alloc(0);
		const sock = net.createConnection({ host, port });

		const finish = (ok: boolean) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			sock.destroy();
			resolve(ok);
		};
		const timer = setTimeout(() => finish(false), timeoutMs);
		sock.on("error", () => finish(false));
		sock.on("end", () => finish(false));
		sock.on("close", () => finish(false));
		sock.on("connect", () => {
			sock.write(Buffer.from([0x05, 0x02, 0x00, 0x02]));
		});
		sock.on("data", (chunk: Buffer) => {
			buf = Buffer.concat([buf, chunk]);
			if (stage === "greeting" && buf.length >= 2) {
				if (buf[0] !== 0x05 || buf[1] !== 0x02) {
					finish(false);
					return;
				}
				buf = buf.subarray(2);
				stage = "auth";
				sock.write(
					Buffer.concat([
						Buffer.from([0x01, uBytes.length]),
						uBytes,
						Buffer.from([pBytes.length]),
						pBytes,
					]),
				);
			}
			if (stage === "auth" && buf.length >= 2) {
				finish(buf[0] === 0x01 && buf[1] === 0x00);
			}
		});
	});
}

function redactSecrets(
	text: string,
	secretValues: readonly (string | undefined)[],
): string {
	let out = text;
	for (const s of secretValues) {
		if (s && s.length >= 4) {
			out = out.split(s).join("[REDACTED]");
		}
	}
	return out;
}

function writePrivateConfig(
	tempDir: string,
	filename: string,
	content: string,
): string {
	if (process.platform !== "win32") {
		try {
			fs.chmodSync(tempDir, 0o700);
		} catch {
			// Ignore chmod failure.
		}
	}
	const cfgPath = path.join(tempDir, filename);
	fs.writeFileSync(cfgPath, content, {
		encoding: "utf8",
		mode: 0o600,
		flag: "wx",
	});
	if (process.platform !== "win32") {
		try {
			fs.chmodSync(cfgPath, 0o600);
		} catch {
			// Ignore chmod failure.
		}
	}
	return cfgPath;
}

function buildBackendCommand(
	backend: string,
	binaryPath: string,
	cfg: TunnelConfigData,
	tempDir: string,
	opts: RenderTunnelConfigOptions,
): [string[], string] {
	if (isAnyTlsConfigData(cfg)) {
		if (backend === "sing-box") {
			const cfgPath = writePrivateConfig(
				tempDir,
				"sing-box.json",
				renderSingboxAnyTlsConfig(cfg, opts),
			);
			return [[binaryPath, "run", "-c", cfgPath], cfgPath];
		}
		if (backend === "mihomo") {
			const cfgPath = writePrivateConfig(
				tempDir,
				"mihomo.yaml",
				renderMihomoAnyTlsConfig(cfg, opts),
			);
			return [[binaryPath, "-f", cfgPath, "-d", tempDir], cfgPath];
		}
		throw new ValueError(
			`AnyTLS requires sing-box or mihomo backend, got '${backend}'.`,
		);
	}
	if (backend === "sing-box") {
		const cfgPath = writePrivateConfig(
			tempDir,
			"sing-box.json",
			renderSingboxWireguardConfig(cfg, opts),
		);
		return [[binaryPath, "run", "-c", cfgPath], cfgPath];
	}
	if (backend === "xray") {
		const cfgPath = writePrivateConfig(
			tempDir,
			"xray.json",
			renderXrayWireguardConfig(cfg, opts),
		);
		return [[binaryPath, "run", "-config", cfgPath], cfgPath];
	}
	if (backend === "mihomo") {
		const cfgPath = writePrivateConfig(
			tempDir,
			"mihomo.yaml",
			renderMihomoWireguardConfig(cfg, opts),
		);
		return [[binaryPath, "-f", cfgPath, "-d", tempDir], cfgPath];
	}
	const cfgPath = writePrivateConfig(
		tempDir,
		"wireproxy.conf",
		renderWireproxyConfig(cfg, opts),
	);
	return [[binaryPath, "-c", cfgPath], cfgPath];
}

function shredFileSync(filePath: string): void {
	for (let attempt = 0; attempt < 4; attempt++) {
		try {
			if (!fs.existsSync(filePath)) return;
			const size = fs.statSync(filePath).size;
			if (size > 0) {
				const fd = fs.openSync(filePath, "r+");
				try {
					const chunk = Buffer.alloc(Math.min(size, 4096), 0);
					let pos = 0;
					while (pos < size) {
						const len = Math.min(size - pos, chunk.length);
						fs.writeSync(fd, chunk, 0, len, pos);
						pos += len;
					}
					fs.fsyncSync(fd);
				} finally {
					fs.closeSync(fd);
				}
			}
			fs.unlinkSync(filePath);
			return;
		} catch {
			if (attempt < 3) {
				Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
			}
		}
	}
}

function killChildSync(proc: ChildProcess | null): void {
	if (!proc) return;
	if (proc.exitCode !== null || proc.signalCode !== null) return;
	try {
		proc.kill("SIGKILL");
	} catch {
		// Process already exited.
	}
	try {
		proc.stdout?.destroy();
		proc.stderr?.destroy();
	} catch {
		// Ignore pipe destroy errors.
	}
}

async function terminateChild(
	proc: ChildProcess | null,
	timeoutMs = 3000,
): Promise<void> {
	if (!proc) return;
	if (proc.exitCode !== null || proc.signalCode !== null) {
		proc.stdout?.destroy();
		proc.stderr?.destroy();
		return;
	}
	await new Promise<void>((resolve) => {
		let done = false;
		const finish = () => {
			if (done) return;
			done = true;
			clearTimeout(termTimer);
			clearTimeout(killTimer);
			proc.stdout?.destroy();
			proc.stderr?.destroy();
			resolve();
		};
		proc.once("exit", finish);
		proc.once("close", finish);
		try {
			proc.kill("SIGTERM");
		} catch {
			finish();
			return;
		}
		const termTimer = setTimeout(() => {
			try {
				proc.kill("SIGKILL");
			} catch {
				// Already exited.
			}
		}, timeoutMs);
		const killTimer = setTimeout(finish, timeoutMs + 1000);
	});
}

export function isActiveTunnelProxy(server?: string | null): boolean {
	if (!server) return false;
	const clean = String(server).trim().toLowerCase();
	for (const tunnel of activeTunnels) {
		if (tunnel.port === null) continue;
		const hostFmt = tunnel.host.includes(":")
			? `[${tunnel.host}]`
			: tunnel.host;
		if (clean === `socks5://${hostFmt}:${tunnel.port}`) return true;
	}
	return false;
}

export class WireGuardTunnel {
	readonly config: TunnelConfigData;
	readonly requestedBackend: TunnelBackend;
	readonly host: string;
	readonly healthcheckTimeout: number;
	readonly healthcheckUrl?: string;
	port: number | null = null;
	backend: string | null = null;
	configPath: string | null = null;

	private readonly explicitBinaryPath?: string;
	private readonly requestedPort: number;
	private readonly username: string;
	private readonly password: string;
	private readonly spawnFn?: (cmd: string[], cfgPath: string) => ChildProcess;
	private readonly healthcheckFn?: WireGuardTunnelOptions["_healthcheckFn"];
	private proc: ChildProcess | null = null;
	private tempDir: string | null = null;
	private stdoutTail = "";
	private stderrTail = "";

	constructor(
		config: WireGuardConfigInput,
		options: WireGuardTunnelOptions = {},
	) {
		this.config = isAnyTlsProxy(config)
			? parseAnyTlsConfig(config as AnyTlsConfigInput)[0]
			: parseWireGuardConfig(config);
		const reqBackend = String(options.backend ?? "auto")
			.trim()
			.toLowerCase();
		if (!TUNNEL_BACKEND_SET.has(reqBackend)) {
			throw new ValueError(
				`Unsupported tunnel backend '${String(options.backend)}'; expected one of ${TUNNEL_BACKENDS.join(", ")}.`,
			);
		}
		this.requestedBackend = reqBackend as TunnelBackend;
		this.explicitBinaryPath = options.binaryPath ?? options.binary_path;
		this.host = assertLoopbackHost(
			options.bindHost ?? options.bind_host ?? "127.0.0.1",
		);
		const port = options.port ?? 0;
		if (!Number.isInteger(port) || port < 0 || port > 65535) {
			throw new ValueError(
				`port must be an integer between 0 and 65535, got ${String(port)}.`,
			);
		}
		this.requestedPort = port;
		this.username = assertNoNewlines(
			options.username ?? `cw_${randomBytes(8).toString("hex")}`,
			"username",
		);
		this.password = assertNoNewlines(
			options.password ?? randomBytes(24).toString("hex"),
			"password",
		);
		const uLen = Buffer.byteLength(this.username, "utf8");
		const pLen = Buffer.byteLength(this.password, "utf8");
		if (uLen < 1 || uLen > 255 || pLen < 1 || pLen > 255) {
			throw new ValueError(
				"SOCKS5 tunnel credentials must be 1 to 255 UTF-8 bytes (RFC 1929).",
			);
		}
		const hcTimeout =
			options.healthcheckTimeout ?? options.healthcheck_timeout ?? 10.0;
		if (
			typeof hcTimeout !== "number" ||
			!Number.isFinite(hcTimeout) ||
			hcTimeout <= 0
		) {
			throw new ValueError(
				`healthcheckTimeout must be positive, got ${String(hcTimeout)}.`,
			);
		}
		this.healthcheckTimeout = hcTimeout;
		this.healthcheckUrl = options.healthcheckUrl ?? options.healthcheck_url;
		this.spawnFn = options._spawnFn;
		this.healthcheckFn = options._healthcheckFn;
	}

	get isAmneziawg(): boolean {
		return this.config.isAmneziawg;
	}

	get isRunning(): boolean {
		return (
			this.proc !== null &&
			this.proc.exitCode === null &&
			this.proc.signalCode === null
		);
	}

	get pid(): number | null {
		return this.proc?.pid ?? null;
	}

	get proxy(): { server: string; username: string; password: string } {
		if (this.port === null) {
			throw new TunnelError(
				"WireGuardTunnel is not running; call start() first.",
			);
		}
		const hostFmt = this.host.includes(":") ? `[${this.host}]` : this.host;
		return {
			server: `socks5://${hostFmt}:${this.port}`,
			username: this.username,
			password: this.password,
		};
	}

	get proxyUrl(): string {
		const p = this.proxy;
		const hostPart = p.server.slice(p.server.indexOf("://") + 3);
		return `socks5://${p.username}:${p.password}@${hostPart}`;
	}

	get redactedProxyUrl(): string {
		if (this.port === null) {
			return "socks5://[REDACTED]@<stopped>";
		}
		const hostFmt = this.host.includes(":") ? `[${this.host}]` : this.host;
		return `socks5://[REDACTED]@${hostFmt}:${this.port}`;
	}

	private secretValues(): (string | undefined)[] {
		if (isAnyTlsConfigData(this.config)) {
			return [this.config.password, this.password];
		}
		return [
			this.config.privateKey,
			this.password,
			...this.config.peers.map((p) => p.presharedKey),
		];
	}

	private cleanupTempDir(): void {
		const td = this.tempDir;
		const cfgPath = this.configPath;
		this.tempDir = null;
		this.configPath = null;
		if (cfgPath) {
			shredFileSync(cfgPath);
		}
		if (td) {
			for (let attempt = 0; attempt < 4; attempt++) {
				try {
					fs.rmSync(td, { recursive: true, force: true });
					if (!fs.existsSync(td)) return;
				} catch {
					// Retry briefly on Windows EBUSY.
				}
				if (attempt < 3) {
					Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
				}
			}
		}
	}

	async start(): Promise<this> {
		if (this.isRunning) return this;

		const [resolvedBackend, exePath] = findTunnelBinary(this.requestedBackend, {
			binaryPath: this.explicitBinaryPath,
			amneziawg: this.config.isAmneziawg,
			anytls: isAnyTlsConfigData(this.config),
		});
		this.backend = resolvedBackend;
		const port = this.requestedPort || (await allocateLoopbackPort(this.host));
		const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-wg-"));
		this.tempDir = tempDir;
		this.port = port;
		this.stdoutTail = "";
		this.stderrTail = "";

		try {
			const [cmd, cfgPath] = buildBackendCommand(
				resolvedBackend,
				exePath,
				this.config,
				tempDir,
				{
					bindHost: this.host,
					bindPort: port,
					username: this.username,
					password: this.password,
				},
			);
			this.configPath = cfgPath;

			const proc = this.spawnFn
				? this.spawnFn(cmd, cfgPath)
				: spawn(cmd[0], cmd.slice(1), {
						stdio: ["ignore", "pipe", "pipe"],
						windowsHide: true,
					});
			this.proc = proc;
			// Continuously drain both pipes so 64 KB OS buffers never deadlock the tunnel.
			proc.stdout?.on("data", (chunk: Buffer | string) => {
				this.stdoutTail = `${this.stdoutTail}${String(chunk)}`.slice(-1200);
			});
			proc.stderr?.on("data", (chunk: Buffer | string) => {
				this.stderrTail = `${this.stderrTail}${String(chunk)}`.slice(-1200);
			});
			ensureExitHook();
			activeTunnels.add(this);

			const hc = this.healthcheckFn ?? verifyLocalSocks5Auth;
			const deadline = Date.now() + this.healthcheckTimeout * 1000;
			let ready = false;
			while (Date.now() < deadline) {
				if (proc.exitCode !== null || proc.signalCode !== null) {
					const rawOut = this.stderrTail.trim() || this.stdoutTail.trim();
					const safeErr = redactSecrets(
						rawOut.slice(-600),
						this.secretValues(),
					);
					const detail = safeErr ? `: ${safeErr}` : "";
					throw new TunnelError(
						`Tunnel backend '${resolvedBackend}' exited early with code ${String(proc.exitCode ?? proc.signalCode)}${detail}`,
					);
				}
				const remSec = Math.max(
					0.05,
					Math.min(0.5, (deadline - Date.now()) / 1000),
				);
				if (await hc(this.host, port, this.username, this.password, remSec)) {
					ready = true;
					break;
				}
				await new Promise((r) => setTimeout(r, 50));
			}

			if (!ready) {
				throw new TunnelError(
					`Tunnel backend '${resolvedBackend}' did not pass local SOCKS5 auth healthcheck within ${this.healthcheckTimeout.toFixed(1)}s.`,
				);
			}
			return this;
		} catch (err) {
			await this.stop();
			throw err;
		}
	}

	async stop(): Promise<void> {
		const proc = this.proc;
		this.proc = null;
		this.port = null;
		activeTunnels.delete(this);
		try {
			await terminateChild(proc);
		} finally {
			this.cleanupTempDir();
		}
	}

	stopSync(): void {
		const proc = this.proc;
		this.proc = null;
		this.port = null;
		activeTunnels.delete(this);
		try {
			killChildSync(proc);
		} finally {
			this.cleanupTempDir();
		}
	}

	async close(): Promise<void> {
		await this.stop();
	}

	toJSON(): Record<string, unknown> {
		return {
			backend: this.backend ?? this.requestedBackend,
			running: this.isRunning,
			proxy: this.redactedProxyUrl,
			is_amneziawg: this.isAmneziawg,
		};
	}

	toString(): string {
		const state = this.isRunning ? "running" : "stopped";
		return `WireGuardTunnel(backend='${this.backend ?? this.requestedBackend}', state=${state}, proxy='${this.redactedProxyUrl}')`;
	}
}

export function registerTunnelPlan(
	proxyServer: string,
	tunnel: WireGuardTunnel,
): void {
	let evicted: WireGuardTunnel | undefined;
	if (tunnelPlans.size >= MAX_TUNNEL_PLANS) {
		const oldest = tunnelPlans.keys().next().value;
		if (oldest !== undefined) {
			evicted = tunnelPlans.get(oldest);
			tunnelPlans.delete(oldest);
		}
	}
	tunnelPlans.set(proxyServer, tunnel);
	if (evicted && evicted !== tunnel) {
		evicted.stopSync();
	}
}

export function takeTunnelPlan(
	fromOptions: Record<string, unknown> | null | undefined,
): WireGuardTunnel | null {
	const proxy = fromOptions?.proxy;
	if (!proxy || typeof proxy !== "object") return null;
	const server = String((proxy as Record<string, unknown>).server ?? "").trim();
	if (!server) return null;
	const tunnel = tunnelPlans.get(server) ?? null;
	if (tunnel) tunnelPlans.delete(server);
	return tunnel;
}

export async function discardTunnelPlan(
	tunnel: WireGuardTunnel | null | undefined,
): Promise<void> {
	if (tunnel) await tunnel.stop();
}

const CRIMSON_TUNNEL_SYM = Symbol("crimson.tunnel");

export async function stopTunnel(target: unknown): Promise<void> {
	if (!target || typeof target !== "object") return;
	const tunnel = (target as Record<PropertyKey, unknown>)[CRIMSON_TUNNEL_SYM];
	if (tunnel instanceof WireGuardTunnel) {
		try {
			await tunnel.stop();
		} catch {
			// Ignore shutdown failure during error recovery.
		}
	}
}

export function attachTunnel<T>(
	target: T,
	tunnel: WireGuardTunnel | null | undefined,
	closeMethod = "close",
): T {
	if (!tunnel || !target || typeof target !== "object") return target;
	const obj = target as Record<PropertyKey, any>;
	const origClose = obj[closeMethod];
	if (typeof origClose !== "function") return target;
	try {
		Object.defineProperty(obj, CRIMSON_TUNNEL_SYM, {
			value: tunnel,
			enumerable: false,
			configurable: true,
		});
	} catch {
		// Ignore non-extensible target stubs.
	}
	obj[closeMethod] = async function (this: any, ...args: any[]) {
		try {
			return await origClose.apply(this, args);
		} finally {
			await tunnel.stop();
		}
	};
	return target;
}

export const is_anytls_proxy = isAnyTlsProxy;
export const is_masque_proxy = isMasqueProxy;
export const is_tunnel_proxy = isTunnelProxy;
export const is_active_tunnel_proxy = isActiveTunnelProxy;
export const is_amneziawg_config = isAmneziawgConfig;
export const split_endpoint_host_port = splitEndpointHostPort;
export const parse_wireguard_config = parseWireGuardConfig;
export const parse_anytls_config = parseAnyTlsConfig;
export const extract_tunnel_spec = extractTunnelSpec;
export const render_wireproxy_config = renderWireproxyConfig;
export const render_singbox_wireguard_config = renderSingboxWireguardConfig;
export const render_singbox_anytls_config = renderSingboxAnyTlsConfig;
export const render_xray_wireguard_config = renderXrayWireguardConfig;
export const render_mihomo_wireguard_config = renderMihomoWireguardConfig;
export const render_mihomo_anytls_config = renderMihomoAnyTlsConfig;
export const find_tunnel_binary = findTunnelBinary;
export const verify_local_socks5_auth = verifyLocalSocks5Auth;
export const register_tunnel_plan = registerTunnelPlan;
export const take_tunnel_plan = takeTunnelPlan;
export const discard_tunnel_plan = discardTunnelPlan;
export const stop_tunnel = stopTunnel;
export const attach_tunnel = attachTunnel;
