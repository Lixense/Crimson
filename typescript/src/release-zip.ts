import { constants, createWriteStream } from "node:fs";
import { mkdir, symlink } from "node:fs/promises";
import { dirname, join } from "node:path";
import { text } from "node:stream/consumers";
import { pipeline } from "node:stream/promises";
import { crc32 } from "node:zlib";
import { openPromise, validateFileName } from "yauzl";

// A browser executable can exceed 350 MiB before counting the archive itself.
export async function extractReleaseZip(file: string, staging: string) {
	const zip = await openPromise(file, { strictFileNames: true });
	const links: [string, string][] = [];
	for await (const entry of zip.eachEntry()) {
		const name = entry.fileName;
		if (name.includes(":")) throw new Error("Invalid release entry name");
		const dest = join(staging, name);
		if (name.endsWith("/")) {
			await mkdir(dest, { recursive: true });
			continue;
		}
		await mkdir(dirname(dest), { recursive: true });
		const mode = entry.externalFileAttributes >>> 16;
		const link = (mode & constants.S_IFMT) === constants.S_IFLNK;
		if (link && entry.uncompressedSize > 4096) {
			throw new Error("Invalid framework link length");
		}
		const stream = await zip.openReadStreamPromise(entry);
		let checksum = 0;
		stream.on("data", (chunk: Buffer) => {
			checksum = crc32(chunk, checksum);
		});
		if (link) {
			const target = await text(stream);
			if (!target || target.includes(":") || validateFileName(target)) {
				throw new Error("Invalid framework link target");
			}
			links.push([target, dest]);
		} else {
			await pipeline(
				stream,
				createWriteStream(dest, {
					flags: "wx",
					mode: mode & 0o111 ? 0o755 : 0o644,
				}),
			);
		}
		if (checksum !== entry.crc32)
			throw new Error("Release ZIP checksum mismatch");
	}
	// Create framework links last so a later file can never be written through one.
	for (const [target, dest] of links) await symlink(target, dest);
}
