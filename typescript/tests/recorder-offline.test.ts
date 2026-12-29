import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import * as recorder from "../src/recorder.js";

const recording = {
	format: "crimson.recording.v1",
	start_url: "https://private.example.test/",
	steps: [
		{ type: "navigate", url: "https://private.example.test/" },
		{ type: "input", redacted: true, value: "private fixture" },
	],
	summary: { total_steps: 999 },
	network: [{ id: "private", url: "https://private.example.test/" }],
	websockets: [{ frames: [{}, {}] }],
} as unknown as recorder.CrimsonRecording;

let dir: string;
let file: string;
const argv = process.argv;
const exit = process.exitCode;
const launch = vi.fn(async () => {
	throw new Error("Launch fixture");
});

beforeEach(() => {
	dir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-offline-"));
	file = path.join(dir, "recording.json");
	vi.resetModules();
	launch.mockClear();
	vi.doMock("../src/sync_api.js", () => ({
		Crimson: launch,
		waitUntilClosed: vi.fn(),
	}));
});

afterEach(() => {
	process.argv = argv;
	process.exitCode = exit;
	vi.doUnmock("../src/sync_api.js");
	vi.restoreAllMocks();
	fs.rmSync(dir, { recursive: true, force: true });
});

async function cli(...args: string[]) {
	let out = "";
	vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
		out += String(chunk);
		return true;
	});
	vi.spyOn(process, "exit").mockImplementation(() => {
		throw new Error("CLI exited");
	});
	process.argv = ["node", "crimson", ...args];
	process.exitCode = 0;
	await import("../src/__main__.js");
	await vi.waitFor(() =>
		expect(Boolean(out) || process.exitCode !== 0).toBe(true),
	);
	vi.mocked(process.stdout.write).mockRestore();
	return out;
}

it("inspects a bundle without reporting recorded values or stale totals", async () => {
	const expected = {
		format: recording.format,
		total_steps: 2,
		total_requests: 1,
		websocket_frames: 2,
		redacted_steps: 1,
		actions: { navigate: 1, input: 1 },
	};
	recorder.saveRecording(file, recording);
	expect(recorder.inspectRecording(recording)).toEqual(expected);
	expect(JSON.parse(await cli("inspect", dir, "--json"))).toEqual(expected);
	expect(launch).not.toHaveBeenCalled();
});

it.each([
	"inspect",
	"replay",
	"codegen",
])("checks step structure before %s", async (command) => {
	fs.writeFileSync(
		file,
		JSON.stringify({
			...recording,
			steps: [{ type: "click" }, { type: "private" }],
		}),
	);
	const output = await cli(command, file);
	expect(process.exitCode).toBe(1);
	expect(output).toContain("Step 2");
	expect(output).not.toContain("private");
	expect(launch).not.toHaveBeenCalled();
});

it("offline recording summary handles singular counts and omits private content", async () => {
	recorder.saveRecording(file, recording);
	const output = await cli("inspect", file);
	expect(output).toContain("2 steps, 1 request, 2 WebSocket frames, 1 redacted step\n");
	expect(output).not.toContain("private");
});

it("offline recording errors keep invalid JSON content private", async () => {
	fs.writeFileSync(file, '{"private":');
	const output = await cli("inspect", file);
	expect(output).toContain("Invalid recording JSON");
	expect(output).not.toContain("private");
	expect(process.exitCode).toBe(1);
});

it("replaces a recording atomically and leaves the previous file on save failure", () => {
	fs.writeFileSync(file, "previous");
	const original = path.join(dir, "original");
	fs.linkSync(file, original);
	recorder.saveRecording(file, recording);
	expect(fs.readFileSync(original, "utf8")).toBe("previous");
	expect(() =>
		recorder.saveRecording(file, { ...recording, value: 1n } as never),
	).toThrow();
	expect(recorder.loadRecording(file)).toEqual(recording);
	expect(fs.readdirSync(dir).sort()).toEqual(["original", "recording.json"]);
});

it.each([
	"record",
	"replay",
])("cleans the temporary profile on failed %s launch", async (command) => {
	recorder.saveRecording(file, recording);
	const output = await cli(
		command,
		...(command === "record" ? ["--output", file] : [file]),
	);
	expect(output).toContain("Launch fixture");
	expect(launch).toHaveBeenCalledOnce();
	const profile = (
		launch.mock.calls[0] as unknown as [{ user_data_dir: string }]
	)[0].user_data_dir;
	expect(fs.existsSync(profile)).toBe(false);
});
