/**
 * The user agent and the client hints come from one identity and must agree.
 * Twin of python/tests/test_clienthints.py.
 */
import { describe, expect, it } from "vitest";
import * as ch from "../src/clienthints.js";

const identity = (os: ch.OsKey): ch.ChromeIdentity => ({
	milestone: 152,
	fullVersion: "152.0.7977.42",
	os,
});
const windows = () => ch.clientHintConfig(identity("win"));

describe("client hints", () => {
	it.each([
		["win", "Windows NT 10.0; Win64; x64", "Win32", "Windows"],
		["mac", "Macintosh; Intel Mac OS X 10_15_7", "MacIntel", "macOS"],
		["lin", "X11; Linux x86_64", "Linux x86_64", "Linux"],
	] as const)("one %s identity gives agreeing values", (osKey, token, platform, chPlatform) => {
		const config = ch.clientHintConfig(identity(osKey));
		expect(config["navigator.userAgent"]).toBe(
			`Mozilla/5.0 (${token}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36`,
		);
		expect(config["navigator.platform"]).toBe(platform);
		expect(config["userAgentData.platform"]).toBe(chPlatform);
		expect(config["userAgentData.uaFullVersion"]).toBe("152.0.7977.42");
		expect(ch.PLATFORM_VERSIONS[osKey]).toContain(
			config["userAgentData.platformVersion"],
		);
		expect(config["userAgentData.architecture"]).toBe(
			osKey === "mac" ? "arm" : "x86",
		);
		expect(config["userAgentData.model"]).toBe("");
		expect(config["userAgentData.mobile"]).toBe(false);
		expect(ch.uaOs(config["navigator.userAgent"])).toBe(osKey);
		expect(ch.assertCoherent(config)).toEqual([]);
	});

	it("puts only the reduced version in the user agent", () => {
		const ua = ch.buildUserAgent(identity("win"));
		expect(ua).toContain("Chrome/152.0.0.0");
		expect(ua).not.toContain("7977");
	});

	it("moves a recorded user agent to the running milestone", () => {
		const recorded =
			"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
		expect(ch.retargetUserAgent(recorded, 152)).toContain(
			"Chrome/152.0.0.0 Safari",
		);
	});

	it.each([
		[
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 GLS/100.10.9939.100",
			"Windows NT 10.0; Win64; x64",
		],
		[
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0",
			"Windows NT 10.0; Win64; x64",
		],
		[
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 OPR/125.0.0.0 (Edition std-1)",
			"Windows NT 10.0; Win64; x64",
		],
		[
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 YaBrowser/25.12.0.0 Safari/537.36",
			"Windows NT 10.0; Win64; x64",
		],
		[
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64; Chromium GOST) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
			"Windows NT 10.0; Win64; x64",
		],
		[
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 15.6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.7499.104 Safari/537.36",
			"Macintosh; Intel Mac OS X 10_15_7",
		],
		[
			"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
			"X11; Linux x86_64",
		],
	])("normalizes fork and unreduced desktop UA %s", (recorded, expectedToken) => {
		const clean = ch.retargetUserAgent(recorded, 158);
		expect(clean).toBe(
			`Mozilla/5.0 (${expectedToken}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36`,
		);
		expect(ch.nonChromeUaToken(clean)).toBeNull();
	});

	it("strips fork suffixes even without a target milestone", () => {
		const avast =
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 GLS/100.10.9939.100";
		expect(ch.retargetUserAgent(avast)).toBe(
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
		);
	});

	it("keeps Mobile token on Android Chrome while stripping trailing fork tokens", () => {
		const mobile =
			"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36";
		expect(ch.nonChromeUaToken(mobile)).toBeNull();
		expect(ch.retargetUserAgent(mobile, 158)).toBe(
			"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
		);
		expect(ch.retargetUserAgent(`${mobile} GLS/100.10.9939.100`, 158)).toBe(
			"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
		);
	});

	it("fill keeps what the config already holds", () => {
		const config: Record<string, any> = {
			"navigator.userAgent": "x",
			"userAgentData.platformVersion": "19.0.0",
		};
		ch.fillClientHints(config, "win", "152.0.7977.42");
		expect(config["navigator.userAgent"]).toBe("x");
		expect(config["userAgentData.platformVersion"]).toBe("19.0.0");
		expect(config["userAgentData.platform"]).toBe("Windows");
	});

	it("leaves the brand list to Chromium", () => {
		// The public build claims Chromium; "Google Chrome" is a Pro feature.
		const config: Record<string, any> = {};
		ch.fillClientHints(config, "win", "158.0.8127.36");
		expect(config).not.toHaveProperty(["userAgentData.brands"]);
		expect(config).not.toHaveProperty(["userAgentData.fullVersionList"]);
	});

	it.each([
		[{ "userAgentData.platform": "Linux" }, "Sec-CH-UA-Platform"],
		[{ "navigator.platform": "MacIntel" }, "navigator.platform"],
		[{ "userAgentData.platformVersion": "11.0.0" }, "Platform-Version"],
		[{ "userAgentData.mobile": true }, "Mobile"],
		[{ "userAgentData.wow64": true }, "WoW64"],
		[{ "userAgentData.model": "Pixel 9" }, "Model"],
		[{ "userAgentData.uaFullVersion": "151.0.1.2" }, "Full-Version"],
		[
			{
				"navigator.userAgent":
					"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36 GLS/100.10.9939.100",
			},
			"GLS/100.10.9939.100",
		],
		[
			{
				"navigator.userAgent":
					"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 YaBrowser/25.12.0.0 Safari/537.36",
			},
			"YaBrowser/25.12.0.0",
		],
		[
			{
				"navigator.userAgent":
					"Mozilla/5.0 (Windows NT 10.0; Win64; x64; Chromium GOST) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
			},
			"Chromium GOST",
		],
		[
			{
				"navigator.userAgent":
					"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/152.0.0.0 Safari/537.36",
			},
			"HeadlessChrome",
		],
	])("reports the contradiction %j", (change, problem) => {
		const problems = ch.assertCoherent({ ...windows(), ...change });
		expect(problems).toHaveLength(1);
		expect(problems[0]).toContain(problem);
	});

	it("has nothing to contradict without a user agent", () => {
		expect(ch.assertCoherent({ "userAgentData.platform": "Linux" })).toEqual(
			[],
		);
	});
});
