/**
 * Public API. Mirrors python/src/crimson/__init__.py (Crimson, NewBrowser,
 * NewContext, their Async* twins, ProfileManager, ContextPool, SessionManager,
 * DefaultAddons, launch_options), plus the package-management and server
 * helpers the TS port has always exported.
 */
import "./node-floor.js";

export { VirtualDisplay } from "camoucore/virtdisplay.js";
export {
	attach,
	type HumanizeBrowserOptions,
	humanizeBrowser,
} from "./_humanize_playwright.js";
export type { DefaultAddon } from "./addons.js";
export { DefaultAddons } from "./addons.js";
export {
	AsyncCrimson,
	AsyncNewBrowser,
	AsyncNewContext,
} from "./async_api.js";
export {
	type CheckStatus,
	type DoctorCheck,
	type DoctorOptions,
	type DoctorReport,
	runDoctor,
} from "./doctor.js";
export * from "./exceptions.js";
export { Screen } from "./fingerprints.js";
export {
	currentHumanConfig,
	cursory,
	type HumanConfig,
	type HumanConfigObject,
	type HumanizeSetting,
	type MyuriOptions,
	myuri,
	type NeuromotorOptions,
	type NormalizedHumanConfig,
	neuromotor,
	neuromotorAll,
	neuromotorKeyboard,
	neuromotorScroll,
	raw,
	validateHumanConfig,
} from "./humanize.js";
export {
	type AcquireLeaseOptions,
	acquireLease,
	b64urlDecode,
	b64urlEncode,
	deriveSealIv,
	deriveSealKey,
	type Ed25519Keypair,
	ed25519GenerateKeypair,
	ed25519Sign,
	ed25519Verify,
	type FetchLike,
	type LeasePayload,
	LeaseRefresher,
	type LeaseRefresherOptions,
	type LeaseResult,
	LicenseClient,
	type LicenseClientOptions,
	LicenseError,
	type LicenseErrorOptions,
	machineFingerprint,
	type ParsedLease,
	parseLease,
	type SealConfigOptions,
	SeatLimitError,
	sealConfigChunks,
	type UnsealConfigOptions,
	unsealConfigChunks,
	type VerifyLeaseOptions,
	verifyLeaseLocally,
	writeLeaseFileAtomic,
} from "./licensing.js";
export {
	findInstalledVersion,
	listInstalled,
	printTree,
} from "./multiversion.js";
export { INSTALL_DIR, OS_NAME } from "./paths.js";
export { CrimsonFetcher, installedVerStr, RepoConfig } from "./pkgman.js";
export {
	type AcquireContextOptions,
	AsyncContextPool,
	AsyncSessionManager,
	ContextPool,
	type ContextPoolOptions,
	type ContextPoolStats,
	type OpenProfileOptions,
	type PooledContextLease,
	type ProxyStrategy,
	SessionManager,
	type SessionManagerOptions,
	type SessionManagerStats,
} from "./pool.js";
export { PRODUCT } from "./product.js";
export {
	CrimsonProfile,
	type FingerprintDrawFn,
	type ProfileCloneOptions,
	type ProfileCreateOptions,
	type ProfileData,
	type ProfileExportOptions,
	type ProfileImportOptions,
	type ProfileLaunchOptions,
	ProfileLock,
	ProfileLockedError,
	type ProfileLockMetadata,
	ProfileManager,
	type ProfileManagerOptions,
	type ProfileUpdateOptions,
	type SerializedScreenBounds,
	validateProfileId,
} from "./profiles.js";
export {
	attachPuppeteerProxyAuth,
	buildPuppeteerLaunchOptions,
	launchPuppeteer,
	type PuppeteerLaunchOptions,
	type PuppeteerLike,
	type PuppeteerOptions,
} from "./puppeteer.js";
export { type LaunchServerOptions, launchServer } from "./server.js";
export {
	Crimson,
	type Headless,
	launchCrimson,
	NewBrowser,
	type NewBrowserOptions,
	NewContext,
	type NewContextOptions,
} from "./sync_api.js";
export {
	buildLaunchOptions,
	type ExtensionPathsInput,
	type LaunchOptions,
	launchOptions,
	launchOptions as launch_options,
	normalizeProxy,
	type ProxyInput,
} from "./utils.js";
export { FallbackWarning, LeakWarning } from "./warnings.js";
