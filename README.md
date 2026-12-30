<p align="center">
  <a href="https://www.crimsonbrowser.com">
    <img src="docs/media/crimson-browser.png" width="100%" alt="Crimson Browser — SDKs for Python, Node.js and .NET">
  </a>
</p>

<p align="center">
  <strong><a href="#install-an-sdk">Install an SDK</a></strong>
  &nbsp; · &nbsp; <a href="https://github.com/Lixense/Crimson-Manager">Desktop Manager</a>
  &nbsp; · &nbsp; <a href="https://www.crimsonbrowser.com/docs">Documentation</a>
  &nbsp; · &nbsp; <a href="https://www.crimsonbrowser.com/status">Service status</a>
</p>

**Mastering the ordinary.** Crimson is a stealth Chromium browser for automation. It runs your existing Playwright, Puppeteer and Selenium scripts in a patched Chromium 159 browser that behaves like an ordinary one. This repository contains the Python, Node.js and .NET SDKs; the browser is downloaded separately.

## Detection and challenge scorecard

All listed suites passed on our Windows baseline with coherent profiles and humanized input. Challenge results also depend on proxy IP reputation and session history.

| Test / Platform | Status | Observed result |
| --- | --- | --- |
| bot.sannysoft.com | PASS | 31 passed, 0 failed, 0 warned |
| CreepJS | PASS | 0% headless, 0% stealth, 0 lies |
| pixelscan.net | PASS | Consistent identity, no masking detected |
| bot.incolumitas.com | PASS | 9/9 New, 6/6 Intoli, 20/21 fpscanner |
| browserleaks.com | PASS | WebGL, Canvas, 212 fonts, WebRTC no leak |
| tls.peet.ws & amiunique.org | PASS | Authentic BoringSSL TLS 1.3 and stock HTTP/2 |
| Cloudflare challenges | PASS | Interactive and non-interactive challenges passed in testing |
| reCAPTCHA v3 | PASS | 0.9 / 1.0 observed in testing |
| deviceandbrowserinfo / fingerprint.com | PASS | Earlier test by Crimson's owner |

## Choose how to start

| I want to… | Start here |
| --- | --- |
| Open and manage profiles on Windows | [Download Manager for Windows x64](https://www.crimsonbrowser.com/manager). Sign in on the website and let Manager install the SDK and browser. |
| Run a test from a project | [Pick an SDK](#install-an-sdk) and run a small headless check. |
| Connect an AI assistant | [Set up the local MCP server](https://github.com/Lixense/Crimson-Manager#connect-an-assistant). You choose the permissions. |
| Review or replay a saved workflow | [Open the Recorder guide](https://www.crimsonbrowser.com/docs#recorder). |

## Install an SDK

The source tree targets **Chromium 159 · Alpha 6**. Published previews may lag the source target and are pinned below; the browser downloads separately and requires an active [trial or subscription](https://www.crimsonbrowser.com/).

| Runtime | Published package | Browser integration |
| --- | --- | --- |
| Python 3.11+ | [crimsonbrowser 0.2.0.dev3](https://pypi.org/project/crimsonbrowser/0.2.0.dev3/) | Playwright, Selenium |
| Node.js 22.15+ | [crimsonbrowser 0.2.0-dev.1](https://www.npmjs.com/package/crimsonbrowser/v/0.2.0-dev.1) | Playwright, Puppeteer, Selenium |
| .NET 8 | [CrimsonBrowser 0.2.0-dev.3](https://www.nuget.org/packages/CrimsonBrowser/0.2.0-dev.3) | Microsoft.Playwright |

<details open>
<summary><strong>Python</strong></summary>

Use a dedicated virtual environment. Follow the interactive login prompt and keep credentials out of your source files.

```sh
python -m pip install "crimsonbrowser==0.2.0.dev3" "playwright==1.62.0"
python -m crimsonbrowser login
python -m crimsonbrowser download
```

You can check the browser without visiting an external site.

```python
from crimsonbrowser import Crimson

with Crimson(headless=True) as browser:
    page = browser.new_page()
    page.set_content("<title>Crimson</title>")
    assert page.title() == "Crimson"
```

</details>

<details>
<summary><strong>Node.js and TypeScript</strong></summary>

Install the explicit preview version. The default npm tag points to a placeholder.

```sh
npm install crimsonbrowser@0.2.0-dev.1 playwright-core@1.62.0
```

This preview needs the separate download-verification setup in the [Node.js installation guide](https://www.crimsonbrowser.com/docs#quickstart). Complete that step before running the download command.

```sh
npx crimsonbrowser login
npx crimsonbrowser download
```

Run this example as an ES module.

```js
import { Crimson } from "crimsonbrowser";

const browser = await Crimson({ headless: true });
try {
  const page = await browser.newPage();
  await page.setContent("<title>Crimson</title>");
  console.log(await page.title());
} finally {
  await browser.close();
}
```

</details>

<details>
<summary><strong>.NET 8</strong></summary>

Add both packages to your project.

```sh
dotnet add package CrimsonBrowser --version 0.2.0-dev.3
dotnet add package Microsoft.Playwright --version 1.62.0
```

Follow the [.NET installation guide](https://www.crimsonbrowser.com/docs#quickstart) to configure access. Keep the launch resources alive while the browser is running and dispose them when your test finishes.

</details>

## Working with sessions

**Profiles** keep data on this device between launches. **Browser contexts** give tests separate cookies and storage while a browser runs. A saved profile uses no live capacity. Close unused contexts and browsers when a test finishes.

The 60-day trial includes one running browser and two live contexts. View the current limits and usage in your [account](https://www.crimsonbrowser.com/dashboard).

[Profile guide](https://www.crimsonbrowser.com/docs#profiles) · [SDK reference](https://www.crimsonbrowser.com/docs#sdk-ref) · [Troubleshooting](https://www.crimsonbrowser.com/docs#troubleshooting) · [Guide for AI tools](https://crimsonbrowser.com/llms.txt)

## About this repository

This repository contains the [Python](python/), [TypeScript](typescript/) and [.NET](dotnet/) clients. The browser is a separate download. See the [SDK license](LICENSE) and [Crimson terms](https://www.crimsonbrowser.com/legal/terms).

Please send security concerns through a private channel. Leave account details, keys, cookies and browser data out of public issues.
