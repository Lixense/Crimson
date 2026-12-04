/* Crimson Browser — Interactive Workbench & Engine Inspector
 * Zero build step, zero external dependencies, works over file:// or HTTP.
 */
(function () {
  "use strict";

  /* ------------------------------------------------------------------
   * 1. Mobile Navigation Toggle
   * ------------------------------------------------------------------ */
  var navToggle = document.getElementById("nav-toggle");
  var siteNav = document.getElementById("site-nav");
  if (navToggle && siteNav) {
    navToggle.addEventListener("click", function () {
      var open = siteNav.classList.toggle("is-open");
      navToggle.setAttribute("aria-expanded", String(open));
    });
    siteNav.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () {
        siteNav.classList.remove("is-open");
        navToggle.setAttribute("aria-expanded", "false");
      });
    });
  }

  /* ------------------------------------------------------------------
   * 2. First-Viewport Interactive Engine Signal Inspector
   * ------------------------------------------------------------------ */
  var INSPECTOR_DATA = {
    identity: {
      title: "Window, Worker & HTTP Client Hints",
      crimson: {
        verdict: "C++ UNIFIED",
        clean: true,
        patch: "Patches 0001–0005",
        copy: "Identity JSON is inherited via process environment at spawn before V8 or the sandbox initializes. Main frames, Web Workers, Service Workers, and server-side Sec-CH-UA-* headers read the exact same C++ struct with zero prototype mutations.",
        code: "navigator.webdriver === false // compiled C++ return; Function.prototype.toString intact"
      },
      "js-shim": {
        verdict: "WORKER DRIFT",
        clean: false,
        patch: "addInitScript() shim",
        copy: "JavaScript overrides run after document creation inside page frames only. Dedicated Workers, Service Workers, and initial HTTP Sec-CH-UA-Platform headers still report the real host OS and hardware.",
        code: "window.navigator.platform !== worker.navigator.platform // detectable cross-context mismatch"
      }
    },
    cdp: {
      title: "CDP Runtime.enable Console Serialization",
      crimson: {
        verdict: "GUARDED",
        clean: true,
        patch: "Patch 0049 · V8 Inspector",
        copy: "A thread-local RAII guard inside V8ConsoleMessage::wrapArguments() skips getter invocation on Error prototypes and bypasses deep console.table() preview generation while preserving full pageerror stacks.",
        code: "console.table(rows50x10) // ~1.1 ms (matches stock Chrome with DevTools closed)"
      },
      "js-shim": {
        verdict: "GETTER TRAP",
        clean: false,
        patch: "Unpatched V8 Inspector",
        copy: "Enabling CDP Runtime.enable invokes Error.prepareStackTrace and prototype name getters whenever a page logs an Error, and stalls console.table() for 1,000–6,000 ms building preview trees.",
        code: "console.log(Object.create(new Error())) // triggers getter side-effect under CDP"
      }
    },
    webrtc: {
      title: "WebRTC Candidates & SOCKS5 UDP Relay",
      crimson: {
        verdict: "EXIT-IP BOUND",
        clean: true,
        patch: "Patches 0030 · 0031 · 0041",
        copy: "Full RFC 1929 SOCKS5 username/password auth operates natively on both TCP and UDP ASSOCIATE sockets. With geoip=True, the resolved exit IP binds directly into WebRTC candidates without an extra network call.",
        code: "proxy=\"socks5://user:pass@exit.example:1080\", geoip=True // TCP + UDP exit aligned"
      },
      "js-shim": {
        verdict: "STUN / AUTH GAP",
        clean: false,
        patch: "Stock Chromium Net",
        copy: "Stock Chromium cannot authenticate to SOCKS5 proxies natively and requires local sidecar relays; misconfigured ICE handling leaks host LAN or public IPv6 candidates directly over UDP.",
        code: "ERR_NO_SUPPORTED_PROXIES // Chromium rejects inline SOCKS5 credentials by default"
      }
    },
    context: {
      title: "Per-Context Identity Isolation",
      crimson: {
        verdict: "1 PROCESS",
        clean: true,
        patch: "Patch 0034 · Target CDP",
        copy: "NewContext() assigns an independent GPU, font list, locale, timezone, header set, and WebRTC address via Target.setBrowserContextIdentity before the context's first renderer process spawns.",
        code: "ctx_b = NewContext(browser, proxy=eu_proxy) // isolated identity, shared browser RAM"
      },
      "js-shim": {
        verdict: "HEAVY / LEAKY",
        clean: false,
        patch: "Emulation overrides",
        copy: "Playwright emulation overrides patch page values without changing GPU/font/worker identity, forcing teams to launch a full standalone browser process per concurrent session.",
        code: "10 identities = 10 browser + 10 GPU + 10 network processes (~2+ GB base overhead)"
      }
    },
    startup: {
      title: "Zero-Flag Process Launch & Proxy Hygiene",
      crimson: {
        verdict: "SILENT BOOT",
        clean: true,
        patch: "Patches 0017 · 0051",
        copy: "Launching the Crimson binary directly with zero CLI flags activates safe stealth defaults automatically. When proxied, patch 0051 strips leaked Proxy-Connection headers and normalizes proxy timing tells.",
        code: "./crimson https://example.com // zero automation flags, zero Proxy-Connection leaks"
      },
      "js-shim": {
        verdict: "FLAG TELLS",
        clean: false,
        patch: "Default driver switches",
        copy: "Standard automation launches pass --enable-automation and expose proxy-induced header artifacts unless every caller manually maintains fragile flag blacklists across Chromium versions.",
        code: "--enable-automation // sets navigator.webdriver=true and alters browser infobar state"
      }
    }
  };

  var inspectorMode = "crimson";
  var activePlane = "identity";

  var modeButtons = document.querySelectorAll("[data-inspector-mode]");
  var planeRows = document.querySelectorAll("[data-plane]");
  var detailTitle = document.getElementById("inspector-detail-title");
  var detailPatch = document.getElementById("inspector-patch-id");
  var detailCopy = document.getElementById("inspector-detail-copy");
  var detailCode = document.getElementById("inspector-code-line");

  function renderInspector() {
    modeButtons.forEach(function (btn) {
      btn.setAttribute("aria-pressed", String(btn.dataset.inspectorMode === inspectorMode));
    });

    Object.keys(INSPECTOR_DATA).forEach(function (key) {
      var badge = document.querySelector('[data-verdict="' + key + '"]');
      if (!badge) return;
      var entry = INSPECTOR_DATA[key][inspectorMode];
      badge.textContent = entry.verdict;
      badge.classList.toggle("is-clean", entry.clean);
      badge.classList.toggle("is-exposed", !entry.clean);
    });

    planeRows.forEach(function (row) {
      row.setAttribute("aria-selected", String(row.dataset.plane === activePlane));
    });

    var current = INSPECTOR_DATA[activePlane];
    var view = current[inspectorMode];
    if (detailTitle) detailTitle.textContent = current.title;
    if (detailPatch) detailPatch.textContent = view.patch;
    if (detailCopy) detailCopy.textContent = view.copy;
    if (detailCode) detailCode.textContent = view.code;
  }

  modeButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      inspectorMode = btn.dataset.inspectorMode;
      renderInspector();
    });
  });

  planeRows.forEach(function (row) {
    row.addEventListener("click", function () {
      activePlane = row.dataset.plane;
      renderInspector();
    });
  });

  renderInspector();

  /* ------------------------------------------------------------------
   * 3. Interactive Multi-SDK Code Switcher
   * ------------------------------------------------------------------ */
  var SDK_SNIPPETS = {
    python: {
      filename: "session.py",
      runtime: "Python 3.11+ · Playwright < 1.63",
      title: "Playwright (Python) — Multi-Context & Persistent Profiles",
      desc: "Draw coherent Chromium 158 identities with zero-extra-call GeoIP WebRTC binding, RFC 1929 SOCKS5 auth, unpacked extensions, and actionability-aware neuromotor input.",
      install: 'pip install -U "crimson-browser[geoip]" && crimson fetch',
      highlights: [
        "NewContext() isolates GPU, fonts, headers & WebRTC inside one process",
        "humanize=True auto-waits for visibility, enabled & stability + per-call human_config",
        "launch_persistent_context() loads unpacked extension_paths cleanly"
      ],
      raw: [
        'from crimson.sync_api import Crimson, NewContext, launch_persistent_context',
        '',
        '# 1. Single browser process, multiple isolated identities via NewContext()',
        'with Crimson(',
        '    os="windows",',
        '    proxy="socks5://user:pass@us-exit.proxy.example:1080",',
        '    geoip=True,          # resolves TZ/locale + injects WebRTC exit IP (0 extra calls)',
        '    humanize=True,       # Sigma-Lognormal cursor + auto-wait actionability',
        ') as browser:',
        '    page = browser.new_page()',
        '    page.goto("https://example.com/checkout")',
        '    # Auto-waits until visible/enabled/stable; accepts per-call human_config',
        '    page.click("#submit-order", human_config={"overshoot_prob": 0.18, "wpm": 68})',
        '',
        '    # Spawn a second coherent identity inside the same Chromium process',
        '    eu_ctx = NewContext(browser, proxy="socks5://user:pass@de-exit.proxy.example:1080")',
        '    eu_page = eu_ctx.new_page()',
        '    eu_page.goto("https://example.com/pricing")',
        '',
        '# 2. Persistent profile with unpacked Chrome extensions',
        'with launch_persistent_context(',
        '    user_data_dir="./profiles/work-01",',
        '    extension_paths=["./extensions/privacy-guard"],',
        '    proxy="socks5://user:pass@us-exit.proxy.example:1080",',
        '    geoip=True,',
        '    humanize=True,',
        ') as context:',
        '    context.pages[0].goto("https://example.com/dashboard")'
      ].join("\n"),
      html: [
        '<span class="tok-kw">from</span> crimson.sync_api <span class="tok-kw">import</span> <span class="tok-type">Crimson</span>, <span class="tok-fn">NewContext</span>, <span class="tok-fn">launch_persistent_context</span>',
        '',
        '<span class="tok-cm"># 1. Single browser process, multiple isolated identities via NewContext()</span>',
        '<span class="tok-kw">with</span> <span class="tok-type">Crimson</span>(',
        '    os=<span class="tok-str">"windows"</span>,',
        '    proxy=<span class="tok-str">"socks5://user:pass@us-exit.proxy.example:1080"</span>,',
        '    geoip=<span class="tok-kw">True</span>,          <span class="tok-cm"># resolves TZ/locale + injects WebRTC exit IP (0 extra calls)</span>',
        '    humanize=<span class="tok-kw">True</span>,       <span class="tok-cm"># Sigma-Lognormal cursor + auto-wait actionability</span>',
        ') <span class="tok-kw">as</span> browser:',
        '    page = browser.<span class="tok-fn">new_page</span>()',
        '    page.<span class="tok-fn">goto</span>(<span class="tok-str">"https://example.com/checkout"</span>)',
        '    <span class="tok-cm"># Auto-waits until visible/enabled/stable; accepts per-call human_config</span>',
        '    page.<span class="tok-fn">click</span>(<span class="tok-str">"#submit-order"</span>, human_config={<span class="tok-str">"overshoot_prob"</span>: <span class="tok-num">0.18</span>, <span class="tok-str">"wpm"</span>: <span class="tok-num">68</span>})',
        '',
        '    <span class="tok-cm"># Spawn a second coherent identity inside the same Chromium process</span>',
        '    eu_ctx = <span class="tok-fn">NewContext</span>(browser, proxy=<span class="tok-str">"socks5://user:pass@de-exit.proxy.example:1080"</span>)',
        '    eu_page = eu_ctx.<span class="tok-fn">new_page</span>()',
        '    eu_page.<span class="tok-fn">goto</span>(<span class="tok-str">"https://example.com/pricing"</span>)',
        '',
        '<span class="tok-cm"># 2. Persistent profile with unpacked Chrome extensions</span>',
        '<span class="tok-kw">with</span> <span class="tok-fn">launch_persistent_context</span>(',
        '    user_data_dir=<span class="tok-str">"./profiles/work-01"</span>,',
        '    extension_paths=[<span class="tok-str">"./extensions/privacy-guard"</span>],',
        '    proxy=<span class="tok-str">"socks5://user:pass@us-exit.proxy.example:1080"</span>,',
        '    geoip=<span class="tok-kw">True</span>,',
        '    humanize=<span class="tok-kw">True</span>,',
        ') <span class="tok-kw">as</span> context:',
        '    context.pages[<span class="tok-num">0</span>].<span class="tok-fn">goto</span>(<span class="tok-str">"https://example.com/dashboard"</span>)'
      ].join("\n")
    },

    typescript: {
      filename: "session.ts",
      runtime: "Node.js 22.15+ · TypeScript · Playwright < 1.63",
      title: "Playwright (TypeScript) — Composable Helpers & NewContext()",
      desc: "First-class TypeScript parity with buildLaunchOptions(), humanizeBrowser(), NewContext() isolation, and persistent extension profiles.",
      install: "npm install crimson-browser && npx crimson fetch",
      highlights: [
        "Composable buildLaunchOptions() and humanizeBrowser() for custom harnesses",
        "Per-call humanConfig overrides with automatic element actionability",
        "Native inline SOCKS5 + HTTP proxy credentials with zero sidecar"
      ],
      raw: [
        'import { chromium } from "playwright";',
        'import { buildLaunchOptions, humanizeBrowser, NewContext } from "crimson-browser";',
        '',
        'const options = await buildLaunchOptions({',
        '  os: "macos",',
        '  proxy: "socks5://user:pass@us-exit.proxy.example:1080",',
        '  geoip: true,',
        '  humanize: true,',
        '});',
        '',
        '// Attach neuromotor input + actionability to a Playwright browser',
        'const browser = humanizeBrowser(await chromium.launch(options), { os: "macos" });',
        'const page = await browser.newPage();',
        'await page.goto("https://example.com/app");',
        'await page.click("button[type=submit]", { humanConfig: { tremorAmp: 0.55 } });',
        '',
        '// Isolated second identity sharing the same Chromium 158 binary',
        'const jpCtx = await NewContext(browser, {',
        '  proxy: "socks5://user:pass@jp-exit.proxy.example:1080",',
        '});',
        'const jpPage = await jpCtx.newPage();',
        'await jpPage.goto("https://example.com/locale");',
        '',
        '// Persistent context with unpacked extensions',
        'const persistOpts = await buildLaunchOptions({',
        '  extensionPaths: ["./extensions/helper"],',
        '  geoip: true,',
        '});',
        'const profile = await chromium.launchPersistentContext("./profiles/ts-01", persistOpts);',
        'await profile.close();',
        'await browser.close();'
      ].join("\n"),
      html: [
        '<span class="tok-kw">import</span> { chromium } <span class="tok-kw">from</span> <span class="tok-str">"playwright"</span>;',
        '<span class="tok-kw">import</span> { <span class="tok-fn">buildLaunchOptions</span>, <span class="tok-fn">humanizeBrowser</span>, <span class="tok-fn">NewContext</span> } <span class="tok-kw">from</span> <span class="tok-str">"crimson-browser"</span>;',
        '',
        '<span class="tok-kw">const</span> options = <span class="tok-kw">await</span> <span class="tok-fn">buildLaunchOptions</span>({',
        '  os: <span class="tok-str">"macos"</span>,',
        '  proxy: <span class="tok-str">"socks5://user:pass@us-exit.proxy.example:1080"</span>,',
        '  geoip: <span class="tok-kw">true</span>,',
        '  humanize: <span class="tok-kw">true</span>,',
        '});',
        '',
        '<span class="tok-cm">// Attach neuromotor input + actionability to a Playwright browser</span>',
        '<span class="tok-kw">const</span> browser = <span class="tok-fn">humanizeBrowser</span>(<span class="tok-kw">await</span> chromium.<span class="tok-fn">launch</span>(options), { os: <span class="tok-str">"macos"</span> });',
        '<span class="tok-kw">const</span> page = <span class="tok-kw">await</span> browser.<span class="tok-fn">newPage</span>();',
        '<span class="tok-kw">await</span> page.<span class="tok-fn">goto</span>(<span class="tok-str">"https://example.com/app"</span>);',
        '<span class="tok-kw">await</span> page.<span class="tok-fn">click</span>(<span class="tok-str">"button[type=submit]"</span>, { humanConfig: { tremorAmp: <span class="tok-num">0.55</span> } });',
        '',
        '<span class="tok-cm">// Isolated second identity sharing the same Chromium 158 binary</span>',
        '<span class="tok-kw">const</span> jpCtx = <span class="tok-kw">await</span> <span class="tok-fn">NewContext</span>(browser, {',
        '  proxy: <span class="tok-str">"socks5://user:pass@jp-exit.proxy.example:1080"</span>,',
        '});',
        '<span class="tok-kw">const</span> jpPage = <span class="tok-kw">await</span> jpCtx.<span class="tok-fn">newPage</span>();',
        '<span class="tok-kw">await</span> jpPage.<span class="tok-fn">goto</span>(<span class="tok-str">"https://example.com/locale"</span>);',
        '',
        '<span class="tok-cm">// Persistent context with unpacked extensions</span>',
        '<span class="tok-kw">const</span> persistOpts = <span class="tok-kw">await</span> <span class="tok-fn">buildLaunchOptions</span>({',
        '  extensionPaths: [<span class="tok-str">"./extensions/helper"</span>],',
        '  geoip: <span class="tok-kw">true</span>,',
        '});',
        '<span class="tok-kw">const</span> profile = <span class="tok-kw">await</span> chromium.<span class="tok-fn">launchPersistentContext</span>(<span class="tok-str">"./profiles/ts-01"</span>, persistOpts);',
        '<span class="tok-kw">await</span> profile.<span class="tok-fn">close</span>();',
        '<span class="tok-kw">await</span> browser.<span class="tok-fn">close</span>();'
      ].join("\n")
    },

    puppeteer: {
      filename: "puppeteer-launch.ts",
      runtime: "Node.js 22.15+ · Puppeteer 22+",
      title: "Puppeteer Adapter — Zero Stealth-Plugin Overhead",
      desc: "Plug Crimson's compiled C++ Chromium 158 binary straight into puppeteer-core without puppeteer-extra-stealth or fragile JS prototype patches.",
      install: "npm install crimson-browser puppeteer-core && npx crimson fetch",
      highlights: [
        "Drops puppeteer-extra-stealth; C++ patches handle identity and CDP console guard",
        "Supports inline SOCKS5 auth, geoip=true WebRTC binding & extensionPaths",
        "Returns a standard Puppeteer Browser instance with zero API lock-in"
      ],
      raw: [
        'import puppeteer from "puppeteer-core";',
        'import { buildPuppeteerLaunchOptions } from "crimson-browser/puppeteer";',
        '',
        'const launchOpts = await buildPuppeteerLaunchOptions({',
        '  os: "windows",',
        '  proxy: "socks5://user:pass@uk-exit.proxy.example:1080",',
        '  geoip: true,',
        '  userDataDir: "./profiles/pptr-01",',
        '  extensionPaths: ["./extensions/session-helper"],',
        '});',
        '',
        '// Standard Puppeteer Browser backed by Crimson C++ Chromium 158',
        'const browser = await puppeteer.launch(launchOpts);',
        'const page = await browser.newPage();',
        '',
        'await page.goto("https://example.com/catalog", { waitUntil: "networkidle2" });',
        'const title = await page.title();',
        'console.log("Loaded:", title);',
        '',
        'await browser.close();'
      ].join("\n"),
      html: [
        '<span class="tok-kw">import</span> puppeteer <span class="tok-kw">from</span> <span class="tok-str">"puppeteer-core"</span>;',
        '<span class="tok-kw">import</span> { <span class="tok-fn">buildPuppeteerLaunchOptions</span> } <span class="tok-kw">from</span> <span class="tok-str">"crimson-browser/puppeteer"</span>;',
        '',
        '<span class="tok-kw">const</span> launchOpts = <span class="tok-kw">await</span> <span class="tok-fn">buildPuppeteerLaunchOptions</span>({',
        '  os: <span class="tok-str">"windows"</span>,',
        '  proxy: <span class="tok-str">"socks5://user:pass@uk-exit.proxy.example:1080"</span>,',
        '  geoip: <span class="tok-kw">true</span>,',
        '  userDataDir: <span class="tok-str">"./profiles/pptr-01"</span>,',
        '  extensionPaths: [<span class="tok-str">"./extensions/session-helper"</span>],',
        '});',
        '',
        '<span class="tok-cm">// Standard Puppeteer Browser backed by Crimson C++ Chromium 158</span>',
        '<span class="tok-kw">const</span> browser = <span class="tok-kw">await</span> puppeteer.<span class="tok-fn">launch</span>(launchOpts);',
        '<span class="tok-kw">const</span> page = <span class="tok-kw">await</span> browser.<span class="tok-fn">newPage</span>();',
        '',
        '<span class="tok-kw">await</span> page.<span class="tok-fn">goto</span>(<span class="tok-str">"https://example.com/catalog"</span>, { waitUntil: <span class="tok-str">"networkidle2"</span> });',
        '<span class="tok-kw">const</span> title = <span class="tok-kw">await</span> page.<span class="tok-fn">title</span>();',
        'console.<span class="tok-fn">log</span>(<span class="tok-str">"Loaded:"</span>, title);',
        '',
        '<span class="tok-kw">await</span> browser.<span class="tok-fn">close</span>();'
      ].join("\n")
    },

    selenium: {
      filename: "selenium_driver.py",
      runtime: "Python 3.11+ · Selenium 4+",
      title: "Drop-In Selenium WebDriver Adapter",
      desc: "Keep existing Selenium 4 suites intact while switching the underlying Chrome binary to Crimson's patched Chromium 158 engine and environment identity plumbing.",
      install: 'pip install -U "crimson-browser[geoip]" selenium && crimson fetch',
      highlights: [
        "CrimsonChrome configures binary path, audited switches & process identity env",
        "Supports SOCKS5 auth, geoip=True exit-IP binding & unpacked extension_paths",
        "Optional dependency: degrades cleanly when selenium is not installed"
      ],
      raw: [
        'from selenium.webdriver.common.by import By',
        'from crimson.selenium import CrimsonChrome',
        '',
        '# Drop-in replacement for selenium.webdriver.Chrome',
        'with CrimsonChrome(',
        '    os="linux",',
        '    proxy="socks5://user:pass@fr-exit.proxy.example:1080",',
        '    geoip=True,',
        '    user_data_dir="./profiles/sel-01",',
        '    extension_paths=["./extensions/qa-tools"],',
        ') as driver:',
        '    driver.get("https://example.com/status")',
        '    heading = driver.find_element(By.TAG_NAME, "h1").text',
        '    assert driver.execute_script("return navigator.webdriver") is False',
        '    print("Verified:", heading)'
      ].join("\n"),
      html: [
        '<span class="tok-kw">from</span> selenium.webdriver.common.by <span class="tok-kw">import</span> <span class="tok-type">By</span>',
        '<span class="tok-kw">from</span> crimson.selenium <span class="tok-kw">import</span> <span class="tok-type">CrimsonChrome</span>',
        '',
        '<span class="tok-cm"># Drop-in replacement for selenium.webdriver.Chrome</span>',
        '<span class="tok-kw">with</span> <span class="tok-type">CrimsonChrome</span>(',
        '    os=<span class="tok-str">"linux"</span>,',
        '    proxy=<span class="tok-str">"socks5://user:pass@fr-exit.proxy.example:1080"</span>,',
        '    geoip=<span class="tok-kw">True</span>,',
        '    user_data_dir=<span class="tok-str">"./profiles/sel-01"</span>,',
        '    extension_paths=[<span class="tok-str">"./extensions/qa-tools"</span>],',
        ') <span class="tok-kw">as</span> driver:',
        '    driver.<span class="tok-fn">get</span>(<span class="tok-str">"https://example.com/status"</span>)',
        '    heading = driver.<span class="tok-fn">find_element</span>(<span class="tok-type">By</span>.TAG_NAME, <span class="tok-str">"h1"</span>).text',
        '    <span class="tok-kw">assert</span> driver.<span class="tok-fn">execute_script</span>(<span class="tok-str">"return navigator.webdriver"</span>) <span class="tok-kw">is</span> <span class="tok-kw">False</span>',
        '    <span class="tok-fn">print</span>(<span class="tok-str">"Verified:"</span>, heading)'
      ].join("\n")
    },

    dotnet: {
      filename: "Program.cs",
      runtime: ".NET 8.0 · C# 12 · Microsoft.Playwright",
      title: ".NET 8 / C# Native Launcher Client",
      desc: "Strongly typed .NET 8 library mirroring Python and TypeScript options, environment-chunked identity serialization, and license key plumbing.",
      install: "dotnet add package Crimson.Browser",
      highlights: [
        "Mirrors LaunchOptions across Python, TypeScript, and C#",
        "Serializes chunked identity environment variables and audited CLI args",
        "Supports CRIMSON_LICENSE_KEY, GeoIp, SOCKS5 auth & ExtensionPaths"
      ],
      raw: [
        'using Crimson;',
        'using Microsoft.Playwright;',
        '',
        'var options = new LaunchOptions',
        '{',
        '    Os = "windows",',
        '    Proxy = "socks5://user:pass@us-exit.proxy.example:1080",',
        '    GeoIp = true,',
        '    Humanize = true,',
        '    ExtensionPaths = new[] { "./extensions/enterprise-helper" },',
        '    LicenseKey = Environment.GetEnvironmentVariable("CRIMSON_LICENSE_KEY")',
        '};',
        '',
        'var launchSpec = CrimsonLauncher.BuildLaunchSpec(options);',
        '',
        'using var playwright = await Playwright.CreateAsync();',
        'await using var context = await playwright.Chromium.LaunchPersistentContextAsync(',
        '    "./profiles/dotnet-01",',
        '    new BrowserTypeLaunchPersistentContextOptions',
        '    {',
        '        ExecutablePath = launchSpec.ExecutablePath,',
        '        Args = launchSpec.Args,',
        '        Env = launchSpec.Environment,',
        '        Headless = false',
        '    });',
        '',
        'var page = context.Pages[0];',
        'await page.GotoAsync("https://example.com");'
      ].join("\n"),
      html: [
        '<span class="tok-kw">using</span> Crimson;',
        '<span class="tok-kw">using</span> Microsoft.Playwright;',
        '',
        '<span class="tok-kw">var</span> options = <span class="tok-kw">new</span> <span class="tok-type">LaunchOptions</span>',
        '{',
        '    Os = <span class="tok-str">"windows"</span>,',
        '    Proxy = <span class="tok-str">"socks5://user:pass@us-exit.proxy.example:1080"</span>,',
        '    GeoIp = <span class="tok-kw">true</span>,',
        '    Humanize = <span class="tok-kw">true</span>,',
        '    ExtensionPaths = <span class="tok-kw">new</span>[] { <span class="tok-str">"./extensions/enterprise-helper"</span> },',
        '    LicenseKey = <span class="tok-type">Environment</span>.<span class="tok-fn">GetEnvironmentVariable</span>(<span class="tok-str">"CRIMSON_LICENSE_KEY"</span>)',
        '};',
        '',
        '<span class="tok-kw">var</span> launchSpec = <span class="tok-type">CrimsonLauncher</span>.<span class="tok-fn">BuildLaunchSpec</span>(options);',
        '',
        '<span class="tok-kw">using var</span> playwright = <span class="tok-kw">await</span> <span class="tok-type">Playwright</span>.<span class="tok-fn">CreateAsync</span>();',
        '<span class="tok-kw">await using var</span> context = <span class="tok-kw">await</span> playwright.Chromium.<span class="tok-fn">LaunchPersistentContextAsync</span>(',
        '    <span class="tok-str">"./profiles/dotnet-01"</span>,',
        '    <span class="tok-kw">new</span> <span class="tok-type">BrowserTypeLaunchPersistentContextOptions</span>',
        '    {',
        '        ExecutablePath = launchSpec.ExecutablePath,',
        '        Args = launchSpec.Args,',
        '        Env = launchSpec.Environment,',
        '        Headless = <span class="tok-kw">false</span>',
        '    });',
        '',
        '<span class="tok-kw">var</span> page = context.Pages[<span class="tok-num">0</span>];',
        '<span class="tok-kw">await</span> page.<span class="tok-fn">GotoAsync</span>(<span class="tok-str">"https://example.com"</span>);'
      ].join("\n")
    }
  };

  var activeSdk = "python";
  var sdkTabs = Array.prototype.slice.call(document.querySelectorAll("[data-sdk]"));
  var sdkPanel = document.getElementById("sdk-panel");
  var sdkCode = document.getElementById("sdk-code");
  var sdkFilename = document.getElementById("sdk-filename");
  var sdkRuntimeNote = document.getElementById("sdk-runtime-note");
  var sdkAsideTitle = document.getElementById("sdk-aside-title");
  var sdkAsideDesc = document.getElementById("sdk-aside-desc");
  var sdkHighlights = document.getElementById("sdk-highlights");
  var sdkInstallCmd = document.getElementById("sdk-install-cmd");
  var copySdkBtn = document.getElementById("copy-sdk-btn");
  var copySdkLabel = document.getElementById("copy-sdk-label");

  var CHECK_ICON_SVG =
    '<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 8.5L6.5 12L13 4.5"/></svg>';

  function renderSdk(key) {
    activeSdk = key;
    var item = SDK_SNIPPETS[key];
    if (!item) return;

    sdkTabs.forEach(function (tab) {
      var selected = tab.dataset.sdk === key;
      tab.setAttribute("aria-selected", String(selected));
      tab.setAttribute("tabindex", selected ? "0" : "-1");
      if (selected && sdkPanel) {
        sdkPanel.setAttribute("aria-labelledby", tab.id);
      }
    });

    if (sdkFilename) sdkFilename.textContent = item.filename;
    if (sdkRuntimeNote) sdkRuntimeNote.textContent = item.runtime;
    if (sdkCode) sdkCode.innerHTML = item.html;
    if (sdkAsideTitle) sdkAsideTitle.textContent = item.title;
    if (sdkAsideDesc) sdkAsideDesc.textContent = item.desc;
    if (sdkInstallCmd) sdkInstallCmd.textContent = item.install;

    if (sdkHighlights) {
      sdkHighlights.innerHTML = item.highlights
        .map(function (text) {
          return "<li>" + CHECK_ICON_SVG + "<span>" + text + "</span></li>";
        })
        .join("");
    }
  }

  sdkTabs.forEach(function (tab, index) {
    tab.addEventListener("click", function () {
      renderSdk(tab.dataset.sdk);
    });
    tab.addEventListener("keydown", function (event) {
      var nextIndex = null;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % sdkTabs.length;
      if (event.key === "ArrowLeft") nextIndex = (index - 1 + sdkTabs.length) % sdkTabs.length;
      if (event.key === "Home") nextIndex = 0;
      if (event.key === "End") nextIndex = sdkTabs.length - 1;
      if (nextIndex !== null) {
        event.preventDefault();
        sdkTabs[nextIndex].focus();
        renderSdk(sdkTabs[nextIndex].dataset.sdk);
      }
    });
  });

  renderSdk("python");

  function copyText(text, button, labelEl) {
    function showCopied() {
      button.classList.add("is-copied");
      labelEl.textContent = "Copied";
      window.setTimeout(function () {
        button.classList.remove("is-copied");
        labelEl.textContent = "Copy";
      }, 1800);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(showCopied, function () {
        fallbackCopy(text, showCopied);
      });
    } else {
      fallbackCopy(text, showCopied);
    }
  }

  function fallbackCopy(text, onDone) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
      onDone();
    } catch (_e) {
      /* Clipboard unavailable in restricted context */
    }
    document.body.removeChild(area);
  }

  if (copySdkBtn && copySdkLabel) {
    copySdkBtn.addEventListener("click", function () {
      var snippet = SDK_SNIPPETS[activeSdk];
      if (snippet) copyText(snippet.raw, copySdkBtn, copySdkLabel);
    });
  }

  /* ------------------------------------------------------------------
   * 4. Architecture Subsystem Filter
   * ------------------------------------------------------------------ */
  var filterButtons = document.querySelectorAll("[data-arch-filter]");
  var archRows = document.querySelectorAll("#arch-ledger .arch-row");

  filterButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var filter = btn.dataset.archFilter;
      filterButtons.forEach(function (b) {
        b.setAttribute("aria-pressed", String(b === btn));
      });
      archRows.forEach(function (row) {
        var visible = filter === "all" || row.dataset.category === filter;
        row.hidden = !visible;
      });
    });
  });

  /* ------------------------------------------------------------------
   * 5. Per-Context Memory Scaling Interactive Model
   * ------------------------------------------------------------------ */
  var slider = document.getElementById("context-slider");
  var countLabel = document.getElementById("context-count-label");
  var crimsonRamLabel = document.getElementById("crimson-ram-label");
  var multiRamLabel = document.getElementById("multi-ram-label");
  var crimsonBar = document.getElementById("crimson-bar");
  var multiBar = document.getElementById("multi-bar");
  var procComparison = document.getElementById("proc-comparison");
  var ramSavings = document.getElementById("ram-savings");

  function updateMemoryModel() {
    if (!slider) return;
    var n = parseInt(slider.value, 10) || 8;
    var BASE_MB = 180;
    var CONTEXT_MB = 65;

    var crimsonMb = BASE_MB + n * CONTEXT_MB;
    var multiMb = n * (BASE_MB + CONTEXT_MB);
    var savingsPct = Math.round(((multiMb - crimsonMb) / multiMb) * 100);
    var ratioPct = Math.max(12, Math.round((crimsonMb / multiMb) * 100));

    function fmtMb(val) {
      if (val >= 1000) return "~" + (val / 1000).toFixed(2) + " GB est.";
      return "~" + val.toLocaleString("en-US") + " MB est.";
    }

    if (countLabel) countLabel.textContent = n + " contexts";
    if (crimsonRamLabel) crimsonRamLabel.textContent = fmtMb(crimsonMb);
    if (multiRamLabel) multiRamLabel.textContent = fmtMb(multiMb);
    if (crimsonBar) crimsonBar.style.width = ratioPct + "%";
    if (multiBar) multiBar.style.width = "100%";
    if (procComparison) procComparison.textContent = "1 shared vs " + n + " separate";
    if (ramSavings) ramSavings.textContent = "~" + savingsPct + "% lower base RAM";
  }

  if (slider) {
    slider.addEventListener("input", updateMemoryModel);
    updateMemoryModel();
  }

  /* ------------------------------------------------------------------
   * 6. Package Install Switcher
   * ------------------------------------------------------------------ */
  var INSTALL_DATA = {
    python: {
      cmd: 'pip install -U "crimson-browser[geoip]" && crimson fetch',
      reqs: "Requires Python 3.11+ and Playwright < 1.63. Optional Selenium adapter degrades cleanly when Selenium is not installed."
    },
    node: {
      cmd: "npm install crimson-browser && npx crimson fetch",
      reqs: "Requires Node.js 22.15+ and Playwright < 1.63 or Puppeteer 22+. Exports composable buildLaunchOptions() and humanizeBrowser()."
    },
    dotnet: {
      cmd: "dotnet add package Crimson.Browser",
      reqs: "Targets .NET 8.0 (C# 12). Pairs cleanly with Microsoft.Playwright via LaunchOptions and CrimsonLauncher.BuildLaunchSpec()."
    }
  };

  var installTabs = document.querySelectorAll("[data-install]");
  var installCmdText = document.getElementById("install-cmd-text");
  var installReqs = document.getElementById("install-reqs");
  var copyInstallBtn = document.getElementById("copy-install-btn");
  var copyInstallLabel = document.getElementById("copy-install-label");
  var activeInstall = "python";

  installTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      activeInstall = tab.dataset.install;
      installTabs.forEach(function (t) {
        t.setAttribute("aria-selected", String(t === tab));
      });
      var info = INSTALL_DATA[activeInstall];
      if (info && installCmdText && installReqs) {
        installCmdText.textContent = info.cmd;
        installReqs.textContent = info.reqs;
      }
    });
  });

  if (copyInstallBtn && copyInstallLabel) {
    copyInstallBtn.addEventListener("click", function () {
      var info = INSTALL_DATA[activeInstall];
      if (info) copyText(info.cmd, copyInstallBtn, copyInstallLabel);
    });
  }
})();
