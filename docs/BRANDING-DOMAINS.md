# Crimson Browser — Brand System & Domain Shortlist

This document defines the visual identity, SVG asset architecture, design tokens, typography pairing, and launch domain strategy for **Crimson Browser**.

---

## 1. Visual Identity & Icon System

### Emblem Concept: Faceted C-Aperture & Precision Kernel

The Crimson mark (`site/assets/crimson-icon.svg`) is constructed on a `64×64` integer coordinate grid using strictly orthogonal (`0°`/`90°`) and `45°` mitered planes:

- **Outer C-Aperture:** Three interlocked geometric facets — an upper highlight jaw (`#E5384B`), a vertical mitered spine (`#C81E32`), and a deep lower return (`#931223`). The right-facing `16`-unit horizontal aperture forms both the letter **C** and a precision optical/stealth gate, reflecting a Chromium engine modified cleanly at the C++ source layer.
- **Inner Precision Kernel:** A centered two-facet diamond (`#FF5266` upper plane, `#C81E32` lower plane) suspended inside the negative-space cavity. It represents the isolated browser core (`NewContext()` / C++ runtime) operating cleanly without external script shims.
- **Dual-Background Contrast:** Because every outer and inner facet uses forged crimson luminance steps rather than pure white or pure black, `crimson-icon.svg` reads clearly on both obsidian dark surfaces (`#09090B`) and light documentation or repository backgrounds (`#FFFFFF`).

### Shipped SVG Assets

| Asset | Path | ViewBox | Purpose & Scale Calibration |
| --- | --- | --- | --- |
| Primary Mark | `site/assets/crimson-icon.svg` | `0 0 64 64` | Repo avatar (`64px`), app icon, documentation mark, and `512px` hero displays. Uniform `11`-unit limb thickness preserves silhouette at every size. |
| Browser Favicon | `site/assets/favicon.svg` | `0 0 32 32` | Optically bolded mark seated on a rounded `#0A0A0E` obsidian plate with a `1.5px` alabaster hairline border and high-contrast `#F3EFEA` center kernel so it stays razor-sharp at `16×16` on light or dark tab bars. |
| Horizontal Wordmark | `site/assets/crimson-wordmark.svg` | `0 0 284 56` | Combines the emblem with custom geometric vector `<path>` letterforms for `CRIMSON` (`#F3EFEA`) and a crimson diamond registration point. Zero `<text>` font dependencies, so it renders identically across browsers, GitHub READMEs, and offline viewers. |

### Clearspace & Usage Discipline

- Maintain at least `25%` of the mark's width as unobstructed clearspace around `crimson-icon.svg`.
- Do not add outer neon glow filters, radial drop halos, or multi-hue purple/blue gradients behind the mark.
- Never distort the `45°` bevel angles or recolor the three crimson facets into flat single-tone fills unless producing a strict monochrome stencil (`#F3EFEA` on dark or `#09090B` on light).

---

## 2. Color Palette Tokens

Crimson uses a **Restrained Obsidian + Forged Crimson** surface system designed for long-duration engineering readability. Surfaces stay deep matte charcoal/obsidian; crimson is reserved for primary actions, active state indicators, structural callouts, and brand identity.

| Role | CSS Custom Property | Hex / Value | Usage & Contrast |
| --- | --- | --- | --- |
| Void Ground | `--bg-void` | `#09090B` | Primary page canvas and header/footer ground. |
| Machined Surface | `--bg-surface` | `#111115` | Alternating bands, inspector header, SDK sidebar, tables. |
| Elevated Plate | `--bg-elevated` | `#17171D` | Secondary hover states, progress tracks, interactive controls. |
| Code Well | `--bg-well` | `#0D0D11` | Code blocks, terminal strips, inset inspector readouts. |
| Crimson Tinted Field | `--bg-crimson-field` | `#1B0A0E` | Subtle crimson-tinted obsidian band for architectural contrast (e.g., isolation section & table header highlight). |
| Primary Crimson | `--crimson` | `#C81E32` | Primary CTA fill, active toggle fill, spine facet, text selection background. |
| Crimson Hover | `--crimson-hover` | `#A81728` | Hover fill for primary crimson CTAs (`>6.8:1` contrast with alabaster ink). |
| Signal Crimson | `--crimson-bright` | `#F04B5D` | Focus rings, patch IDs, slider accents, display emphasis (`>5.2:1` on `--bg-void`). |
| Deep Crimson | `--crimson-deep` | `#931223` | Active/pressed CTA state, lower mark facet. |
| Crimson Wash | `--crimson-wash` | `rgba(200, 30, 50, 0.12)` | Active tab and selected inspector row tint. |
| Primary Ink | `--ink-primary` | `#F3EFEA` | Warm alabaster headings and primary copy (`>16:1` on `--bg-void`). |
| Secondary Ink | `--ink-secondary` | `#B5AFA7` | Warm pewter body copy and table descriptions (`>7.8:1` on `--bg-void`). |
| Muted Ink | `--ink-muted` | `#98928A` | Metadata, file paths, footnotes (`>5.6:1` on crimson-tinted obsidian). |
| Hairline Rule | `--rule-hairline` | `rgba(243, 239, 234, 0.10)` | Structural dividers, table rows, ledger rules. |
| Strong Rule | `--rule-strong` | `rgba(243, 239, 234, 0.20)` | Workbench frames, table borders, secondary buttons. |
| Verified Status | `--status-ok` | `#38B882` | Clean C++ verification badges and comparison checkmarks. |
| Warning Status | `--status-warn` | `#D99B38` | Partial capability notes in comparison tables. |
| Exposed / Fail Status | `--status-fail` | `#D94A59` | Unpatched/JS-shim gap indicators in runtime audit views. |

---

## 3. Typography Pairing

All three font families are self-hosted as variable WOFF2 subsets under `site/assets/fonts/` (`latin` + `latin-ext`) so the static site renders identically offline (`file://`) or behind strict corporate proxies with zero third-party CDN requests.

| Role | Family | Weights | CSS Variable | Application Rules |
| --- | --- | --- | --- | --- |
| Display & Headings | **Archivo** | `500–800` | `--font-display` | Engineered grotesque with crisp geometric terminals. `h1` at `clamp(2.55rem, 4.6vw, 4.15rem)`, weight `800`, tracking `-0.032em`, `line-height: 1.04`. |
| Body & UI | **Public Sans** | `400–600` | `--font-body` | High-legibility technical sans for body copy (`16px`, `line-height: 1.6`, measure `60–68ch`), navigation, tables, and buttons. |
| Code & Telemetry | **JetBrains Mono** | `400–600` | `--font-mono` | Reserved strictly for code blocks, CLI install commands, Chromium version pins, patch IDs (`0001–0051`), and tabular metrics (`font-variant-numeric: tabular-nums`). |

---

## 4. Curated ~$1/Year Launch Domain Shortlist

For early distribution, documentation, and landing-page testing on a minimal budget, several ICANN-accredited registrars (**Porkbun**, **Spaceship**, and **Namecheap**) regularly run **~$0.99–$2.00 first-year promotional registrations** on modern generic TLDs (`.xyz`, `.site`, `.online`, `.cfd`, `.sbs`, `.click`, `.top`).

> **Verification note:** Domain availability and exact promotional pricing fluctuate daily by registrar and ICANN fee promos. Always confirm live availability, WHOIS privacy inclusion, and renewal terms directly at checkout before purchasing.

### Recommended Launch Candidates (~$1/Year First-Year Promo Tier)

| Candidate Domain | TLD Tier | Typical Year-1 Promo* | Typical Registrars | Brand & Positioning Rationale |
| --- | --- | --- | --- | --- |
| `crimsonbrowser.xyz` | `.xyz` | ~$1.00–$2.00 | Porkbun, Spaceship, Namecheap | Clear, literal product name; `.xyz` is widely recognized in developer tooling and open-source infrastructure. |
| `getcrimson.xyz` | `.xyz` | ~$1.00–$2.00 | Porkbun, Spaceship, Namecheap | Short action-verb pattern (`get<product>`); pairs cleanly with `curl` / install docs. |
| `usecrimson.site` | `.site` | ~$0.99–$1.99 | Porkbun, Namecheap, Spaceship | Clean imperative developer phrasing; zero ambiguity on product name. |
| `crimsonengine.xyz` | `.xyz` | ~$1.00–$2.00 | Porkbun, Spaceship | Emphasizes the compiled C++ Chromium engine rather than a generic wrapper. |
| `crimsonbrowser.site` | `.site` | ~$0.99–$1.99 | Porkbun, Namecheap | Direct, self-explanatory landing page domain for early commercial previews. |
| `crimsonbrowser.online` | `.online` | ~$0.99–$1.99 | Namecheap, Porkbun | Readable full name; suitable for docs/landing host before migrating to `.dev`. |
| `crimsonweb.sbs` | `.sbs` | ~$0.99–$1.50 | Porkbun, Spaceship | Ultra-short 10-character stem (`Side By Side` / web engine); consistently among the lowest promo prices. |
| `crimsoncore.cfd` | `.cfd` | ~$0.99–$1.50 | Porkbun, Spaceship | Very low first-year cost for staging/mirroring binaries or preview builds. |
| `crimsonrun.click` | `.click` | ~$0.99–$1.50 | Porkbun, Namecheap | Short and memorable for quickstart/install redirects, though less formal for primary brand mail. |
| `crimsonbrowser.top` | `.top` | ~$0.99–$1.80 | Porkbun, Spaceship | Low-cost defensive/launch option; best kept for web redirects rather than outbound transactional email. |

*\*Indicative first-year promo ranges observed on Porkbun, Spaceship, and Namecheap; excludes occasional ICANN ~$0.18–$0.20 fees or premium registry tiers.*

### Top 3 Picks for Immediate Launch

1. **`crimsonbrowser.xyz`** — Best overall balance of instant name clarity, developer familiarity, and ~$1–$2 year-1 cost.
2. **`getcrimson.xyz`** — Shortest, cleanest CLI/quickstart URL (`https://getcrimson.xyz`) with strong memorability.
3. **`crimsonbrowser.site`** — Clean backup if `.xyz` candidates are taken or flagged as registry-premium.

---

## 5. Renewal-Cost Warning & Deliverability Caveats

Budget ~$1/year promotional TLDs come with real operational tradeoffs that should be planned for upfront:

1. **Steep Year-2 Renewal Jump:** First-year ~$0.99–$2.00 discounts apply to **Year 1 only**. Standard Year-2 renewals typically jump to:
   - `.xyz`: ~$11–$15/year
   - `.sbs` / `.cfd` / `.top` / `.click`: ~$7–$15/year
   - `.site` / `.online`: ~$25–$38/year (often **more expensive** to renew than `.com` or `.dev`!)
   - **Rule:** Never enable auto-renew blindly on `.site` or `.online`; treat them strictly as 12-month launch bridges unless the renewal quote beats `.dev`.
2. **Corporate Firewall & Email Reputation:** Some enterprise web filters and mail gateways apply stricter spam scoring to `.top`, `.cfd`, `.click`, and `.xyz`. Avoid sending licensing/billing emails directly from a `.cfd` or `.top` domain; wait until migrating to `.dev` / `.com` / `.io` (or use a dedicated verified transactional domain with strict SPF, DKIM, and DMARC).
3. **Registrar Hygiene:** Prefer **Porkbun** or **Spaceship** for transparent renewal tables and free WHOIS privacy by default; disable upsells (paid SSL, email forwarding add-ons) since static hosting (Cloudflare Pages, GitHub Pages, Netlify) issues TLS certificates automatically.

---

## 6. Future `.dev` / `.sh` / `.io` Upgrade Path

Once Crimson Browser transitions from initial launch to sustained commercial licensing and SDK distribution, upgrade to a permanent developer-grade primary domain:

### Target Permanent Domains (Ranked)

| Priority | Domain Pattern | Typical Annual Cost | Why Upgrade Here |
| --- | --- | --- | --- |
| 1 | `crimsonbrowser.dev` or `getcrimson.dev` | ~$12–$15/yr | Built-in HSTS preload (HTTPS enforced by every browser), instant engineering credibility, flat predictable renewal pricing. |
| 2 | `crimson.sh` or `crimsonbrowser.sh` | ~$35–$45/yr | High-signal CLI/systems engineering cachet; ideal for shell install scripts (`curl -fsSL https://crimson.sh/install.sh`). |
| 3 | `crimsonbrowser.io` or `crimsonengine.io` | ~$35–$48/yr | Strong B2B SaaS / infrastructure recognition for enterprise procurement teams. |
| 4 | `crimsonbrowser.com` | ~$10–$12/yr | Lowest long-term renewal and strongest email deliverability if available at standard registration pricing. |

### Zero-Downtime Migration Checklist (Promo TLD -> Permanent Domain)

1. **Keep the promo domain active through its paid year** and configure Cloudflare/DNS **HTTP 301 permanent redirects** (preserving path and query string) to the new `.dev` / `.sh` / `.io` apex.
2. **Update `<link rel="canonical">` and Open Graph URLs** on `site/index.html` plus package metadata in PyPI (`pyproject.toml`), npm (`package.json`), and NuGet (`Crimson.csproj`).
3. **Verify TLS before switching DNS** — `.dev` is on the browser HSTS preload list, so plain HTTP will never load; ensure automatic HTTPS is issued on the host before cutting over.
4. **Update binary release download manifests** only with backward-compatible redirects so pinned CI installations continue resolving cleanly.
5. **Switch outbound licensing/support email** to the permanent domain with `SPF`, `DKIM`, and `DMARC (p=quarantine/reject)` configured before retiring the launch domain.
