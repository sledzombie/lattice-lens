<p align="center">
  <img src="./public/lattice-lens-avatar.png" alt="Lattice Lens" width="112" height="112" />
</p>

<h1 align="center">Lattice Lens</h1>

<p align="center">
  A Chrome extension that checks whether the website you are visiting uses post-quantum encryption.<br />
  It inspects every server the tab talks to and gives the page a score from <code>0</code> to <code>100</code>.
</p>

---

## Why

In **September 2022**, the NSA announced **CNSA 2.0** (Commercial National Security Algorithm Suite 2.0), setting a multi-year transition timeline toward quantum-resistant algorithms for National Security Systems. Following that announcement and NIST's finalization of **FIPS 203 (ML-KEM)** in **August 2024**, browsers, CDNs, and large web services have put much more focus on deploying post-quantum cryptography (PQC).

The main concern behind early migration is **harvest now, decrypt later** (HNDL). Classical key exchange algorithms such as X25519 and P-256 remain secure against conventional computers, and large-scale fault-tolerant quantum computers do not exist today. Still, encrypted traffic captured now could be decrypted years later if capable quantum hardware is eventually built. That risk matters most for long-lived sensitive data such as banking, healthcare, email, or private messages.

To prepare for this, Chrome and many servers now negotiate **post-quantum hybrid key exchange**. It combines a classical algorithm with **ML-KEM** (Module-Lattice-Based Key-Encapsulation Mechanism), a lattice-based post-quantum algorithm. A common hybrid group in Chrome is `X25519MLKEM768`. Even if one side is weakened in the future, the other still protects the session.

Even as adoption grows, two practical gaps make it hard to see what a webpage is actually doing:

1. **Chrome does not show post-quantum status at a glance.** You have to open Chrome DevTools and inspect individual requests by hand.
2. **One webpage is rarely one connection.** A modern site often connects to 10 to 50 servers for APIs, login widgets, embedded iframes, scripts, WebSockets, and analytics. The main homepage may negotiate ML-KEM while a background API or subdomain still uses classical TLS 1.3 or TLS 1.2.

Lattice Lens audits the active tab in one click and lists every server with its observed protocol and key exchange.

## Important Caveats

- **Use this only if you know what you are doing.** Lattice Lens is a personal, unpacked developer extension. It uses `chrome.debugger`, which is a privileged browser permission. Inspect the code yourself and consider running an independent red-team review with AI coding agents before loading it in your browser.
- **Not all web traffic is sensitive.** A lower score does not automatically mean a site is unsafe. Public assets such as static icons, fonts, or images served over a CDN without ML-KEM carry little to no harvest-now-decrypt-later risk compared to login, payment, healthcare, or private API endpoints. Check the per-server list to see whether a lagging server actually handles sensitive data.

## How It Works

Lattice Lens runs only when you ask it to. It does not monitor your browsing in the background.

1. Click the Lattice Lens icon in Chrome and press **Audit Tab**.
2. The extension attaches Chrome's built-in DevTools protocol (`chrome.debugger`) to the active tab and reloads the page with the browser cache disabled. Reloading without cache forces fresh network connections so Chrome reports real encryption details.
3. As the page loads, Lattice Lens records the protocol (`TLS 1.3`, `QUIC`, `TLS 1.2`, or plaintext) and key exchange group for every server (`hostname:port`) contacted by:
   - the main page,
   - embedded frames (iframes),
   - background scripts (Web Workers), and
   - real-time connections (WebSockets).
4. Once the page finishes loading and network traffic is quiet for 3 seconds (or after 15 seconds at most), Lattice Lens detaches the debugger automatically.
5. The toolbar badge shows the final `0–100` score in green, yellow, or red. Open the popup to see every server sorted with the weakest ones at the top.

### A Note on WebSockets

Chrome's debugger reports unencrypted `ws://` WebSockets directly, but it does not expose TLS handshake details for encrypted `wss://` WebSockets. For public `wss://` servers that have no other HTTPS traffic on the page, Lattice Lens sends a single lightweight `GET` request (with no cookies and no redirects) right before finishing the audit so Chrome reports that server's TLS settings. Localhost and private network addresses are never probed.

## How Scores Are Calculated

### 1. Per-Server Tiers

Each unique server (`hostname:port`) is assigned a tier based on its **worst** observed connection during the audit:

| Tier | Base Score | What It Means |
| --- | --- | --- |
| **PQC Ready** | `100` | `TLS 1.3` or `QUIC` using an `ML-KEM` hybrid key exchange (for example, `X25519MLKEM768`). |
| **Classical Modern** | `65` | `TLS 1.3` or `QUIC` using classical key exchange only (for example, `X25519` or `P-256`). |
| **Legacy** | `30` | `TLS 1.2`. Older protocol without modern TLS 1.3 or ML-KEM support. |
| **Insecure** | `0` | Unencrypted `http://` or `ws://`, deprecated `TLS 1.0`/`TLS 1.1`, or a broken TLS state. |

### 2. Resource Weights

Not every network request carries the same risk. A login API call is more sensitive than a background logo image. Each server is weighted by the highest-priority resource type it served:

- **3x weight:** Main page (`Document`), API calls (`XHR`, `Fetch`), and `WebSocket` connections.
- **2x weight:** JavaScript (`Script`) and embedded frames (`Subdocument`).
- **1x weight:** Images, stylesheets, fonts, media, beacons, and other assets.

The baseline score is the weighted average across all observed servers:

- **Green (`80–100`):** Strong post-quantum readiness.
- **Yellow (`50–79`):** Modern encryption, but missing post-quantum key exchange on important servers.
- **Red (`0–49`):** Legacy TLS 1.2 on critical endpoints or unencrypted traffic.

### 3. Weakest-Link Caps

A high average from dozens of static image servers should not hide a weak main site or an unencrypted API. Four hard caps prevent misleading scores:

- **Cap at `0`:** Any unencrypted or insecure `Document`, `XHR`, or `Fetch` server forces the whole tab score to `0`.
- **Cap at `49` (red):** If the main page itself uses `TLS 1.2`, the tab cannot score above `49`.
- **Cap at `79` (yellow):** If the main page lacks `ML-KEM` (classical TLS 1.3/QUIC), the tab cannot score above `79`.
- **Cap at `79` (yellow):** If the main page's TLS handshake could not be verified during the audit, the tab cannot score green.

Click the `?` button in the popup header at any time to review these rules. For full technical details, see [SPEC.md](./SPEC.md).

## Optional AI Mode (OpenRouter)

By default, Lattice Lens works **100% locally** and makes zero external API calls.

If you want deeper context, open the **AI** drawer in the popup and connect an [OpenRouter](https://openrouter.ai/) API key. You can search and pick from OpenRouter's full model list directly in the drawer.

When enabled, AI mode adds three things:

1. **Owner and purpose labels:** Infers who runs unfamiliar subdomains (for example, `Walmart · Telemetry` or `Google · Tracker / Ads`) using hostnames and TLS certificate domains.
2. **Dynamic score:** Adjusts the baseline score based on site sensitivity and server purpose (for example, penalizing a lagging payment API more than a public image CDN). All deterministic weakest-link caps remain strictly enforced.
3. **Ask AI tab:** Lets you click any server row or ask plain-English questions about why the score landed where it did. You can also opt in to OpenRouter web search if you want the model to look up unfamiliar hostnames.

### Privacy in AI Mode

- Chrome only grants network permission to `https://openrouter.ai/*` when you save your key. Clearing your settings removes both the key and the permission.
- Dynamic scoring sends only **hostnames, ports, TLS/cipher metadata, resource types, and certificate root domains**. It never sends URL paths, query strings, cookies, or page content.
- In Ask AI, your typed questions are also sent to OpenRouter (and to search providers only if you check the opt-in web search box).

## Project Layout

- `src/core/`: Pure TypeScript scoring logic, CDP event parsers, formatting, and prompt builders. Contains no Chrome or DOM APIs so every rule is unit-tested in Node.
- `src/shared/`: Shared OpenRouter HTTP client and configuration helpers used by both the background worker and the popup.
- `src/background/`: Chrome Manifest V3 service worker that manages debugger sessions, timeouts, and per-tab session storage.
- `src/popup/`: Plain TypeScript and CSS popup interface (no frontend frameworks).
- `public/manifest.json`: Extension manifest (`minimum_chrome_version: 125`, `debugger`, `storage`, `activeTab`, and optional `https://openrouter.ai/*`).

## Build and Install in Chrome

### Requirements

- Node.js 20+ and `npm`
- Google Chrome 125 or newer

### Build Commands

```bash
npm install
npm run typecheck    # Run strict TypeScript checks
npx vitest run       # Run unit tests in Node
npm run build        # Build the extension into dist/
```

### Load Unpacked in Chrome

1. Run `npm run build`.
2. Open `chrome://extensions` in Chrome.
3. Turn on **Developer mode** in the top-right corner.
4. Click **Load unpacked** and select the `dist/` folder.

## License

[MIT](./LICENSE)
