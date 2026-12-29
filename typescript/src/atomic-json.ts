import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

export function atomicWriteJson(filePath: string, payload: unknown): void {
	const resolved = path.resolve(filePath);
	const dir = path.dirname(resolved);
	fs.mkdirSync(dir, { recursive: true });
	const tmpPath = path.join(
		dir,
		`.${path.basename(resolved)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`,
	);
	try {
		fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, {
			encoding: "utf8",
			mode: 0o600,
		});
		fs.renameSync(tmpPath, resolved);
	} catch (error) {
		try {
			fs.rmSync(tmpPath, { force: true });
		} catch {
			// Ignore cleanup failure.
		}
		throw error;
	}
}
