# Crimson Browser for Node.js

**Mastering the ordinary.** Crimson is a stealth Chromium browser for automation. Use it from Node.js with Playwright below 1.63; the browser is downloaded separately.
This source tree targets Chromium `159.0.8154.112-alpha.6`; the published
preview package below may lag the source target. The default npm `latest` tag
points to a placeholder. Install the version below to get the SDK and its
built-in public key for verifying official downloads.

```sh
npm install crimsonbrowser@0.2.0-dev.4 playwright-core@1.62.0
npx crimsonbrowser login
npx crimsonbrowser download
npx crimsonbrowser doctor
```

An interactive first launch without credentials also offers login. Press Enter
to request a trial, confirm the policies and verify your email. Use the hosted
link when human verification is required. Paste your key at the hidden prompt.
Crimson verifies it, releases the verification seat and saves the key in the local cache.
Protect that folder. For automation, set `CRIMSON_LICENSE_KEY` in a secret manager.
CI and redirected input never prompt. Use `CRIMSON_NONINTERACTIVE=1` to opt out.

`download` and `install` install the local browser and matching fonts. Use
`fetch` to provision the additional runtime components as well.

```sh
npx crimsonbrowser download language
npx crimsonbrowser download language fr
npx crimsonbrowser download macos --output ./mac-release
npx crimsonbrowser download windows --core-only --output ./windows-release
```

The language command works offline. It checks installed interface packs
or the paired browser's language list before installation. Set `locale: "fr"` at launch to use French.
No separate language transfer is needed. A matching platform installs locally.
A different platform exports the SDK's paired ZIPs into `crimson-downloads`
without changing the active installation. `--output` always exports.
Export targets are `linux` and `windows` on x64 and `macos` on Apple Silicon.
The `linux-arm64` and `macos-intel` selectors need a paired release containing those builds.
Existing files are verified before reuse. Without `--core-only`, the matching
font pack is included.
An exported archive does not replace platform signing or notarization.

Set `CRIMSON_CACHE_ROOT` before starting the process to install browsers under
`<root>/crimson`. Use a private directory for each independent install.
`npx crimsonbrowser fetch` leaves unrelated files and existing profiles in place.
For a private release mirror, set
`CRIMSON_MANIFEST_PUBKEY` to its trusted public verification key in hex and point
`CRIMSON_DOWNLOAD_URL` at the release feed. Catalog installs require a signed
manifest and verify the browser and font pack against its SHA-256 digests.
Keep the session verification key in `CRIMSON_LICENSE_PUBKEY` separate from the
release key.

## Open a page

Save the example in an ES module. The browser and its contexts use the Playwright API.
```ts
import { Crimson } from "crimsonbrowser";

const browser = await Crimson({ headless: true });
try {
  const page = await browser.newPage();
  await page.goto("https://example.com");
  console.log(await page.title());
} finally {
  await browser.close();
}
```

If your project already imports Chromium from Playwright, you can pass it to
`await NewBrowser(chromium, { headless: true })` after importing `NewBrowser` from
`crimsonbrowser`. Keep your existing pages, locators and assertions.

## Pool ordinary Playwright contexts

Each online browser acquires its own session. Saving a license key with a service
URL verifies access and returns the verification seat. Keep the saved key private.
All browsers share a live context allowance across the license. Idle pool entries
count. Close the pool when finished. A larger `maxConcurrent` cannot increase the
allowance. Keep the licensing service reachable during use.

Use `ContextPool.forPlaywright` to call the browser's own `newContext` with
Playwright options. This works with either Playwright or Crimson and performs
no external location lookup. For this example set `CUSTOMER_ROUTE_A` and
`CUSTOMER_ROUTE_B` to HTTP test proxies you control. A route change applies to
a new context. A one-use limit keeps preferences separate across tasks.
```ts
import { Crimson, ContextPool } from "crimsonbrowser";

const browser = await Crimson({ headless: true });
const pool = ContextPool.forPlaywright(browser, { maxConcurrent: 2, maxUses: 1 });
try {
  for (const label of ["A", "B"]) {
    const server = process.env["CUSTOMER_ROUTE_" + label];
    if (!server) throw new Error("Missing route " + label);
    await pool.use(async context => {
      const page = await context.newPage();
      await page.goto("https://example.com");
      console.log(await page.title());
    }, { proxy: server });
  }
} finally {
  await pool.close();
  await browser.close();
}
```

The default `new ContextPool(browser, options)` uses Crimson's `NewContext`.
If no language is specified, it uses Chromium's recorded default language list.
Use this pool with a browser started by Crimson. Per-context proxies in that
mode require GeoIP support. A reused context retains site data until retired.

## Record and check a browser test

Call `const page = await recorder.startPage()` on a new `CrimsonRecorder`.
This uses the context's first page or creates one and finishes connecting the
recorder before navigation. Use `await recorder.stop()` to finish. Keep output
private because recordings can contain URLs and page content even with default
redaction. Use a test account and synthetic input. Keep secrets out of command
arguments.

Start an app you control, then replace the example address. Complete one task.
Close the browser or press Ctrl+C and wait for the save message. Review the
actions and destination before replaying, since replay can submit forms.

```sh
npx crimsonbrowser record http://127.0.0.1:8000 -o flow.json --bundle-dir ./my_flow
npx crimsonbrowser replay flow.json --strict
npx crimsonbrowser codegen flow.json --lang typescript -o automate.ts
```

Use `npx crimsonbrowser inspect flow.json` or
`npx crimsonbrowser inspect ./my_flow --json`. Both forms validate the structure and show
counts without opening a browser or printing recorded URLs and field values.
In an application, call `inspectRecording` for the same offline check.

```ts
import { inspectRecording } from "crimsonbrowser";

const report = inspectRecording("./my_flow");
if (!report.total_steps) throw new Error("Record an interaction first.");
console.log(report.actions);
```

Step numbers in validation messages start at 1. Check the indicated step in
your private recording. The CLI also checks the file before replay or code generation.

## Reopen a named profile

Close a profile before opening it again. Keep the profile directory private and
out of version control.
```ts
import { ProfileManager } from "crimsonbrowser";

const profiles = new ProfileManager("./private-profiles");
const profile = await profiles.getOrCreate("cinema");
for (const firstVisit of [true, false]) {
  const context = await profile.launch({ headless: true });
  try {
    const page = await context.newPage();
    await page.goto("https://example.com");
    if (firstVisit) {
      await page.evaluate(() => {
        localStorage.setItem("theme", "dark");
        document.cookie = "theme=dark; Max-Age=3600; Path=/";
      });
    } else {
      console.log(await page.evaluate(() => localStorage.getItem("theme")));
      console.log(await page.evaluate(() => document.cookie.includes("theme=dark")));
    }
  } finally {
    await context.close();
  }
}
```

See the [SDK guide](https://www.crimsonbrowser.com/docs) for licensing, error
codes, recording and replay. Native exit 77 means the browser could not accept
the authorization. A standard session authorization may last up to 24 hours
without renewal.
