/* Crimson Browser — Interactive Product Preview, Quickstart, RAM Calculator & Tech Drawer
 * Zero build step, zero external dependencies, works cleanly over file:// or HTTP.
 */
(function () {
  "use strict";

  /* ------------------------------------------------------------------
   * 1. Mobile Navigation & Engineering Drawer Deep-Link
   * ------------------------------------------------------------------ */
  var navToggle = document.getElementById("nav-toggle");
  var siteNav = document.getElementById("site-nav");
  var techDrawer = document.getElementById("tech-drawer");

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

  document.querySelectorAll('[data-open-drawer="true"]').forEach(function (link) {
    link.addEventListener("click", function () {
      if (techDrawer) techDrawer.open = true;
    });
  });

  if (window.location.hash === "#engineering-notes" && techDrawer) {
    techDrawer.open = true;
  }

  /* ------------------------------------------------------------------
   * 2. Hero Live Session Preview (Plain-English Buyer Comparison)
   * ------------------------------------------------------------------ */
  var PREVIEW_DATA = {
    stealth: {
      crimson: {
        pill: "Ready Out of Box",
        sub: "Real Chrome headers, GPU, audio & OS fonts",
        ok: true,
        summary:
          "Every browser check—window, background workers, WebGL hardware, and HTTP headers—agrees automatically with zero startup flags or JavaScript shims.",
        snippet: 'with Crimson(proxy="socks5://user:pass@us.proxy:1080", geoip=True) as browser:'
      },
      standard: {
        pill: "Flags Exposed",
        sub: "Headless & webdriver signals visible to sites",
        ok: false,
        summary:
          "Standard headless Chrome exposes automation flags on startup, and injected JS stealth plugins leave mismatches inside Web Workers and HTTP headers.",
        snippet: "// JS stealth plugins run too late to fix initial HTTP hints or Workers"
      }
    },
    proxy: {
      crimson: {
        pill: "Zero IP Leaks",
        sub: "1-line login; timezone & WebRTC auto-synced",
        ok: true,
        summary:
          "Pass authenticated SOCKS5 or HTTP proxies directly in one URL. With geoip=True, Crimson matches timezone, locale, and WebRTC exit IP automatically.",
        snippet: 'Crimson(proxy="socks5://user:pass@de.proxy:1080", geoip=True)'
      },
      standard: {
        pill: "Needs Relay",
        sub: "No SOCKS5 login; host WebRTC & timezone drift",
        ok: false,
        summary:
          "Stock Chrome rejects inline SOCKS5 username/password proxies without a local forwarder script and can leak host timezone or UDP addresses.",
        snippet: "ERR_NO_SUPPORTED_PROXIES // stock Chrome rejects SOCKS5 auth"
      }
    },
    human: {
      crimson: {
        pill: "Built-In",
        sub: "Natural curves, target settle pause & cadence",
        ok: true,
        summary:
          "Set humanize=True once. Clicks, scrolls, and typing follow realistic human motion curves, auto-wait for buttons to stabilize, and pause naturally before pressing.",
        snippet: 'page.click("#checkout", human_config={"wpm": 72})'
      },
      standard: {
        pill: "Robotic 0 ms",
        sub: "Instant teleport clicks & uniform keystrokes",
        ok: false,
        summary:
          "Default automation drivers teleport the cursor straight to element centers and click in 0 milliseconds with machine-uniform timing.",
        snippet: "element.click() // instant 0 ms jump with zero pointer trajectory"
      }
    },
    memory: {
      crimson: {
        pill: "~1.0 GB RAM",
        sub: "Shared ContextPool inside one browser process",
        ok: true,
        summary:
          "ContextPool runs 25 completely isolated identities—separate cookies, proxies, GPUs, and timezones—inside a single shared Chrome engine.",
        snippet: "pool = ContextPool(browser, max_size=25, max_uses=50)"
      },
      standard: {
        pill: "~7.5 GB RAM",
        sub: "25 separate full browser processes spawned",
        ok: false,
        summary:
          "Without engine-level context isolation, running 25 clean profiles forces you to spawn 25 full browsers—multiplying your monthly cloud VPS bill.",
        snippet: "25 profiles x ~300 MB = ~7.5 GB RAM (requires 16 GB VPS)"
      }
    },
    updates: {
      crimson: {
        pill: "Always Current",
        sub: "Rebased onto official Chrome every 2 weeks",
        ok: true,
        summary:
          "Crimson rebases onto official Chrome Stable every two weeks with 20-minute warm CI builds, keeping your browser version indistinguishable from everyday users.",
        snippet: "crimson fetch  # pulls latest ~200 MB Chrome Stable build"
      },
      standard: {
        pill: "Lags Months",
        sub: "Antidetect forks & plugins fall behind Chrome",
        ok: false,
        summary:
          "Heavy antidetect desktop apps often trail official Chrome by months, turning an outdated browser version string into an easy signal.",
        snippet: "User-Agent: Chrome/130.0.0.0 // outdated milestone stands out"
      }
    }
  };

  var previewMode = "crimson";
  var activeCheck = "stealth";
  var previewModeBtns = document.querySelectorAll("[data-preview-mode]");
  var previewRows = document.querySelectorAll("[data-check]");
  var previewSummary = document.getElementById("preview-summary");
  var previewSnippet = document.getElementById("preview-snippet");

  function renderPreview() {
    previewModeBtns.forEach(function (btn) {
      btn.setAttribute("aria-pressed", String(btn.dataset.previewMode === previewMode));
    });

    Object.keys(PREVIEW_DATA).forEach(function (key) {
      var pill = document.querySelector('[data-pill="' + key + '"]');
      var sub = document.querySelector('[data-sub="' + key + '"]');
      var state = PREVIEW_DATA[key][previewMode];
      if (pill) {
        pill.textContent = state.pill;
        pill.classList.toggle("is-ok", state.ok);
        pill.classList.toggle("is-bad", !state.ok);
      }
      if (sub) {
        sub.textContent = state.sub;
      }
    });

    previewRows.forEach(function (row) {
      row.setAttribute("aria-selected", String(row.dataset.check === activeCheck));
    });

    var activeState = PREVIEW_DATA[activeCheck][previewMode];
    if (previewSummary) previewSummary.textContent = activeState.summary;
    if (previewSnippet) previewSnippet.textContent = activeState.snippet;
  }

  previewModeBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      previewMode = btn.dataset.previewMode;
      renderPreview();
    });
  });

  previewRows.forEach(function (row) {
    row.addEventListener("click", function () {
      activeCheck = row.dataset.check;
      renderPreview();
    });
  });

  renderPreview();

  /* ------------------------------------------------------------------
   * 3. Concise 6-12 Line Quickstart Switcher
   * ------------------------------------------------------------------ */
  var SDK_SNIPPETS = {
    python: {
      filename: "quickstart.py",
      runtime: "Python 3.11+ · Playwright",
      title: "Python Quickstart",
      desc: "One import gives you a stealth Chrome session with inline SOCKS5 auth, automatic GeoIP timezone & WebRTC matching, and humanized clicks.",
      install: 'pip install -U "crimson-browser[geoip]" && crimson fetch',
      highlights: [
        "Zero startup flags—coherent identity works out of the box",
        "Scale to dozens of isolated sessions with ContextPool",
        "Supports unpacked Chrome extensions via extension_paths"
      ],
      raw: [
        "from crimson import Crimson",
        "",
        "with Crimson(",
        '    proxy="socks5://user:pass@us.proxy.example:1080",',
        "    geoip=True,      # syncs timezone, locale & WebRTC IP",
        "    humanize=True,   # natural mouse curves & typing",
        ") as browser:",
        "    page = browser.new_page()",
        '    page.goto("https://example.com")',
        '    page.click("button[type=submit]")'
      ].join("\n"),
      html: [
        '<span class="tok-kw">from</span> crimson <span class="tok-kw">import</span> <span class="tok-type">Crimson</span>',
        "",
        '<span class="tok-kw">with</span> <span class="tok-type">Crimson</span>(',
        '    proxy=<span class="tok-str">"socks5://user:pass@us.proxy.example:1080"</span>,',
        '    geoip=<span class="tok-kw">True</span>,      <span class="tok-cm"># syncs timezone, locale &amp; WebRTC IP</span>',
        '    humanize=<span class="tok-kw">True</span>,   <span class="tok-cm"># natural mouse curves &amp; typing</span>',
        ') <span class="tok-kw">as</span> browser:',
        '    page = browser.<span class="tok-fn">new_page</span>()',
        '    page.<span class="tok-fn">goto</span>(<span class="tok-str">"https://example.com"</span>)',
        '    page.<span class="tok-fn">click</span>(<span class="tok-str">"button[type=submit]"</span>)'
      ].join("\n")
    },

    typescript: {
      filename: "quickstart.ts",
      runtime: "Node.js 22.15+ · TypeScript · Playwright",
      title: "TypeScript Quickstart",
      desc: "Launch Crimson directly with launchCrimson() or plug into existing harnesses with ContextPool and NewContext().",
      install: "npm install crimson-browser && npx crimson fetch",
      highlights: [
        "First-class launchCrimson(), NewContext() & ContextPool exports",
        "Inline SOCKS5 & HTTP proxy credentials with zero sidecar",
        "Auto-waits for elements before humanized clicks and typing"
      ],
      raw: [
        'import { launchCrimson } from "crimson-browser";',
        "",
        "const browser = await launchCrimson({",
        '  proxy: "socks5://user:pass@us.proxy.example:1080",',
        "  geoip: true,",
        "  humanize: true,",
        "});",
        "",
        "const page = await browser.newPage();",
        'await page.goto("https://example.com");',
        'await page.click("button[type=submit]");',
        "await browser.close();"
      ].join("\n"),
      html: [
        '<span class="tok-kw">import</span> { <span class="tok-fn">launchCrimson</span> } <span class="tok-kw">from</span> <span class="tok-str">"crimson-browser"</span>;',
        "",
        '<span class="tok-kw">const</span> browser = <span class="tok-kw">await</span> <span class="tok-fn">launchCrimson</span>({',
        '  proxy: <span class="tok-str">"socks5://user:pass@us.proxy.example:1080"</span>,',
        '  geoip: <span class="tok-kw">true</span>,',
        '  humanize: <span class="tok-kw">true</span>,',
        "});",
        "",
        '<span class="tok-kw">const</span> page = <span class="tok-kw">await</span> browser.<span class="tok-fn">newPage</span>();',
        '<span class="tok-kw">await</span> page.<span class="tok-fn">goto</span>(<span class="tok-str">"https://example.com"</span>);',
        '<span class="tok-kw">await</span> page.<span class="tok-fn">click</span>(<span class="tok-str">"button[type=submit]"</span>);',
        '<span class="tok-kw">await</span> browser.<span class="tok-fn">close</span>();'
      ].join("\n")
    },

    puppeteer: {
      filename: "puppeteer.ts",
      runtime: "Node.js 22.15+ · Puppeteer 22+",
      title: "Puppeteer Drop-In",
      desc: "Run standard Puppeteer scripts on Crimson's native Chrome engine—no puppeteer-extra-stealth plugin needed.",
      install: "npm install crimson-browser puppeteer-core && npx crimson fetch",
      highlights: [
        "Drops fragile puppeteer-extra-stealth JS shims completely",
        "Native SOCKS5 auth, geoip WebRTC sync & extensionPaths",
        "Returns a standard Puppeteer Browser instance"
      ],
      raw: [
        'import puppeteer from "puppeteer-core";',
        'import { launchPuppeteer } from "crimson-browser";',
        "",
        "const browser = await launchPuppeteer(puppeteer, {",
        '  proxy: "socks5://user:pass@uk.proxy.example:1080",',
        "  geoip: true,",
        "});",
        "",
        "const page = await browser.newPage();",
        'await page.goto("https://example.com", { waitUntil: "networkidle2" });',
        "await browser.close();"
      ].join("\n"),
      html: [
        '<span class="tok-kw">import</span> puppeteer <span class="tok-kw">from</span> <span class="tok-str">"puppeteer-core"</span>;',
        '<span class="tok-kw">import</span> { <span class="tok-fn">launchPuppeteer</span> } <span class="tok-kw">from</span> <span class="tok-str">"crimson-browser"</span>;',
        "",
        '<span class="tok-kw">const</span> browser = <span class="tok-kw">await</span> <span class="tok-fn">launchPuppeteer</span>(puppeteer, {',
        '  proxy: <span class="tok-str">"socks5://user:pass@uk.proxy.example:1080"</span>,',
        '  geoip: <span class="tok-kw">true</span>,',
        "});",
        "",
        '<span class="tok-kw">const</span> page = <span class="tok-kw">await</span> browser.<span class="tok-fn">newPage</span>();',
        '<span class="tok-kw">await</span> page.<span class="tok-fn">goto</span>(<span class="tok-str">"https://example.com"</span>, { waitUntil: <span class="tok-str">"networkidle2"</span> });',
        '<span class="tok-kw">await</span> browser.<span class="tok-fn">close</span>();'
      ].join("\n")
    },

    selenium: {
      filename: "selenium_run.py",
      runtime: "Python 3.11+ · Selenium 4+",
      title: "Selenium WebDriver Drop-In",
      desc: "Swap selenium.webdriver.Chrome for CrimsonChrome to keep every existing locator while upgrading to native stealth.",
      install: 'pip install -U "crimson-browser[geoip]" selenium && crimson fetch',
      highlights: [
        "1-line replacement for selenium.webdriver.Chrome",
        "Wires SOCKS5 auth, GeoIP & Chrome extensions automatically",
        "Zero changes to existing By.* selectors or waits"
      ],
      raw: [
        "from crimson import CrimsonChrome",
        "from selenium.webdriver.common.by import By",
        "",
        "with CrimsonChrome(",
        '    proxy="socks5://user:pass@fr.proxy.example:1080",',
        "    geoip=True,",
        ") as driver:",
        '    driver.get("https://example.com")',
        '    print(driver.find_element(By.TAG_NAME, "h1").text)'
      ].join("\n"),
      html: [
        '<span class="tok-kw">from</span> crimson <span class="tok-kw">import</span> <span class="tok-type">CrimsonChrome</span>',
        '<span class="tok-kw">from</span> selenium.webdriver.common.by <span class="tok-kw">import</span> <span class="tok-type">By</span>',
        "",
        '<span class="tok-kw">with</span> <span class="tok-type">CrimsonChrome</span>(',
        '    proxy=<span class="tok-str">"socks5://user:pass@fr.proxy.example:1080"</span>,',
        '    geoip=<span class="tok-kw">True</span>,',
        ') <span class="tok-kw">as</span> driver:',
        '    driver.<span class="tok-fn">get</span>(<span class="tok-str">"https://example.com"</span>)',
        '    <span class="tok-fn">print</span>(driver.<span class="tok-fn">find_element</span>(<span class="tok-type">By</span>.TAG_NAME, <span class="tok-str">"h1"</span>).text)'
      ].join("\n")
    },

    dotnet: {
      filename: "Program.cs",
      runtime: ".NET 8.0 · C# 12 · Microsoft.Playwright",
      title: "C# (.NET 8) Client",
      desc: "Strongly typed .NET 8 launcher configuring Crimson binary paths, inline SOCKS5 auth, WebRTC IP, and Playwright options.",
      install: "dotnet add package Crimson.Browser",
      highlights: [
        "Same clean options across Python, TypeScript, and C#",
        "Native SOCKS5 credentials, WebRtcIp & ExtensionPaths",
        "Works directly with Microsoft.Playwright on Windows, Linux & Mac"
      ],
      raw: [
        "using Crimson;",
        "using Microsoft.Playwright;",
        "",
        "var built = CrimsonLauncher.BuildLaunchOptions(new LaunchOptions {",
        '    ProxyUrl = "socks5://user:pass@us.proxy.example:1080",',
        '    Timezone = "America/New_York",',
        "    NativeGpu = OperatingSystem.IsWindows(),",
        "});",
        "using var pw = await Playwright.CreateAsync();",
        "await using var browser = await pw.Chromium.LaunchAsync(new() {",
        "    ExecutablePath = built.ExecutablePath, Args = built.Args,",
        "    Env = built.Env, IgnoreDefaultArgs = built.IgnoreDefaultArgs,",
        "});",
        'await (await browser.NewPageAsync()).GotoAsync("https://example.com");'
      ].join("\n"),
      html: [
        '<span class="tok-kw">using</span> Crimson;',
        '<span class="tok-kw">using</span> Microsoft.Playwright;',
        "",
        '<span class="tok-kw">var</span> built = <span class="tok-type">CrimsonLauncher</span>.<span class="tok-fn">BuildLaunchOptions</span>(<span class="tok-kw">new</span> <span class="tok-type">LaunchOptions</span> {',
        '    ProxyUrl = <span class="tok-str">"socks5://user:pass@us.proxy.example:1080"</span>,',
        '    Timezone = <span class="tok-str">"America/New_York"</span>,',
        "    NativeGpu = <span class=\"tok-type\">OperatingSystem</span>.<span class=\"tok-fn\">IsWindows</span>(),",
        "});",
        '<span class="tok-kw">using var</span> pw = <span class="tok-kw">await</span> <span class="tok-type">Playwright</span>.<span class="tok-fn">CreateAsync</span>();',
        '<span class="tok-kw">await using var</span> browser = <span class="tok-kw">await</span> pw.Chromium.<span class="tok-fn">LaunchAsync</span>(<span class="tok-kw">new</span>() {',
        "    ExecutablePath = built.ExecutablePath, Args = built.Args,",
        "    Env = built.Env, IgnoreDefaultArgs = built.IgnoreDefaultArgs,",
        "});",
        '<span class="tok-kw">await</span> (<span class="tok-kw">await</span> browser.<span class="tok-fn">NewPageAsync</span>()).<span class="tok-fn">GotoAsync</span>(<span class="tok-str">"https://example.com"</span>);'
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
  var copyInstallBtn = document.getElementById("copy-install-btn");
  var copyInstallLabel = document.getElementById("copy-install-label");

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

  function copyText(text, button, labelEl, idleText) {
    function showCopied() {
      button.classList.add("is-copied");
      labelEl.textContent = "Copied";
      window.setTimeout(function () {
        button.classList.remove("is-copied");
        labelEl.textContent = idleText;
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
      if (snippet) copyText(snippet.raw, copySdkBtn, copySdkLabel, "Copy Code");
    });
  }

  if (copyInstallBtn && copyInstallLabel) {
    copyInstallBtn.addEventListener("click", function () {
      var snippet = SDK_SNIPPETS[activeSdk];
      if (snippet) copyText(snippet.install, copyInstallBtn, copyInstallLabel, "Copy");
    });
  }

  /* ------------------------------------------------------------------
   * 4. Interactive RAM & Cloud Server Cost Calculator
   * ------------------------------------------------------------------ */
  var slider = document.getElementById("context-slider");
  var countLabel = document.getElementById("context-count-label");
  var poolCodeSize = document.getElementById("pool-code-size");
  var crimsonRamLabel = document.getElementById("crimson-ram-label");
  var multiRamLabel = document.getElementById("multi-ram-label");
  var crimsonBar = document.getElementById("crimson-bar");
  var multiBar = document.getElementById("multi-bar");
  var vpsTierComparison = document.getElementById("vps-tier-comparison");
  var monthlyCostSaved = document.getElementById("monthly-cost-saved");
  var ramSavingsPct = document.getElementById("ram-savings-pct");

  var VPS_TIERS = [
    { gb: 1, cost: 6 },
    { gb: 2, cost: 12 },
    { gb: 4, cost: 24 },
    { gb: 8, cost: 48 },
    { gb: 16, cost: 96 },
    { gb: 32, cost: 192 },
    { gb: 64, cost: 384 }
  ];

  function pickVpsTier(ramMb) {
    var neededGbWithHeadroom = (ramMb * 1.25) / 1024;
    for (var i = 0; i < VPS_TIERS.length; i++) {
      if (VPS_TIERS[i].gb >= neededGbWithHeadroom) return VPS_TIERS[i];
    }
    return VPS_TIERS[VPS_TIERS.length - 1];
  }

  function fmtRam(mb) {
    if (mb >= 1000) return "~" + (mb / 1000).toFixed(1) + " GB RAM";
    return "~" + mb.toLocaleString("en-US") + " MB RAM";
  }

  function updateCalculator() {
    if (!slider) return;
    var n = parseInt(slider.value, 10) || 25;
    var SHARED_BASE_MB = 240;
    var PER_CONTEXT_MB = 32;
    var SEPARATE_BROWSER_MB = 300;

    var crimsonMb = SHARED_BASE_MB + n * PER_CONTEXT_MB;
    var separateMb = n * SEPARATE_BROWSER_MB;
    var savingsPct = Math.round(((separateMb - crimsonMb) / separateMb) * 100);
    var ratioPct = Math.max(10, Math.round((crimsonMb / separateMb) * 100));

    var crimsonVps = pickVpsTier(crimsonMb);
    var separateVps = pickVpsTier(separateMb);
    var monthlySaved = Math.max(0, separateVps.cost - crimsonVps.cost);
    var yearlySaved = monthlySaved * 12;

    if (countLabel) countLabel.textContent = n + " sessions";
    if (poolCodeSize) poolCodeSize.textContent = String(n);
    if (crimsonRamLabel) crimsonRamLabel.textContent = fmtRam(crimsonMb);
    if (multiRamLabel) multiRamLabel.textContent = fmtRam(separateMb);
    if (crimsonBar) crimsonBar.style.width = ratioPct + "%";
    if (multiBar) multiBar.style.width = "100%";

    if (vpsTierComparison) {
      vpsTierComparison.textContent =
        crimsonVps.gb + " GB ($" + crimsonVps.cost + "/mo) vs " + separateVps.gb + " GB ($" + separateVps.cost + "/mo)";
    }
    if (monthlyCostSaved) {
      monthlyCostSaved.textContent =
        "Save ~$" + monthlySaved.toLocaleString("en-US") + "/mo ($" + yearlySaved.toLocaleString("en-US") + "/yr)";
    }
    if (ramSavingsPct) {
      ramSavingsPct.textContent = savingsPct + "% less RAM used";
    }
  }

  if (slider) {
    slider.addEventListener("input", updateCalculator);
    updateCalculator();
  }

  /* ------------------------------------------------------------------
   * 5. Bottom Engineering Drawer Patch Filter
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
})();
