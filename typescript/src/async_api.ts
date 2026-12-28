/**
 * TypeScript twin of python/src/crimson/async_api.py.
 *
 * playwright-core has a single, promise-based API, so the async entry points
 * are the same functions as sync_api.ts under Python's async names. The
 * behaviours async_api.py adds over sync_api.py (the per-driver pin lock) live
 * there already.
 */
export {
	Crimson as AsyncCrimson,
	NewBrowser as AsyncNewBrowser,
	type NewBrowserOptions,
	NewContext as AsyncNewContext,
	type NewContextOptions,
	waitUntilClosed,
	waitUntilClosed as wait_until_closed,
} from "./sync_api.js";
