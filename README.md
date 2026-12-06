# Lattice Lens

An on-demand Chrome Manifest V3 extension that inspects the active tab's TLS/QUIC and WebSocket connections—including cross-origin iframes (OOPIFs) and Web Workers—via Chrome DevTools Protocol (`chrome.debugger`), scores post-quantum (`ML-KEM`) readiness (`0–100`), displays a color-coded score on the toolbar badge, and provides an origin breakdown with optional OpenRouter AI dynamic scoring and Q&A.

## Features

- **Full-tab transport capture:** Audits main frame, cross-origin iframes (`Target.setAutoAttach`), Web Workers, and WebSockets (`ws://` directly; public `wss://`-only origins via lightweight pre-detach `GET` TLS probes in an isolated world).
- **Deterministic Static Score (`0–100`):** Zero external calls by default—scores every observed `hostname:port` by worst-case protocol and key exchange, weighted by resource priority (`3x` Document/XHR/Fetch/WebSocket, `2x` Script/Subdocument, `1x` other) with weakest-link caps.
- **Optional OpenRouter AI Dynamic Score & Ask AI:** Configure any OpenRouter model (e.g., `google/gemini-2.5-flash`, `openai/gpt-4o-mini`, `anthropic/claude-haiku-4.5`) in the popup's **AI** drawer. Uses `optional_host_permissions` pinned exclusively to `https://openrouter.ai/*`, sending hostnames + TLS/cert metadata only—never URL paths, query strings, or page content. Infers origin **Owner · Role** (`Primary`, `Auth / Pay`, `API`, `Telemetry`, `Tracker / Ads`, `Static CDN`), computes a guarded dynamic score, and unlocks an **Ask AI** tab (with optional OpenRouter web search plugin).
- **Transparent Rules (`?`):** Click `?` in the popup header to view the exact scoring & labeling rules shared with the AI backend.

## Scoring Tiers

| Tier | Score | Criteria |
| --- | --- | --- |
| **PQC Ready** | `100` | `TLS 1.3` or `QUIC` with an `MLKEM` key exchange group (e.g., `X25519MLKEM768`) |
| **Classical Modern** | `65` | `TLS 1.3` or `QUIC` without `MLKEM` |
| **Legacy** | `30` | `TLS 1.2` |
| **Insecure** | `0` | `http://`, `ws://`, `TLS 1.0`, `TLS 1.1`, or insecure TLS state |

Weakest-link caps (enforced in both Static and Dynamic modes):
- Any insecure `Document`, `XHR`, or `Fetch` origin caps the tab score at **`0`**.
- A `legacy` (`TLS 1.2`) main `Document` origin caps the tab score at **`49`** (`red`).
- A `classical_modern` (non-PQC) main `Document` origin caps the tab score at **`79`** (`yellow`).

See [SPEC.md](./SPEC.md) for the full specification.

## Project Structure

- `src/core/` — Pure TypeScript contract (`types.ts`), scoring (`scoring.ts`), CDP parsers (`cdp.ts`), formatting (`format.ts`), OpenRouter dynamic scoring (`risk.ts`), and Q&A context/rules (`chat.ts`), 100% unit-testable in Node with zero browser/DOM imports.
- `src/shared/` — Shared OpenRouter transport and config helper (`openrouter.ts`) used by both the service worker and popup.
- `src/background/` — MV3 service worker (`index.ts`) and bounded `chrome.storage.session` audit state (`storage.ts`).
- `src/popup/` — Modular vanilla TypeScript + CSS popup UI (`main.ts`, `dom.ts`, `rulesView.ts`, `settingsView.ts`, `chatView.ts`, `styles.css`).
- `public/manifest.json` — Chrome Manifest V3 definition (`minimum_chrome_version: 125`, `debugger`, `storage`, `activeTab`, plus `optional_host_permissions: ["https://openrouter.ai/*"]`).

## Development

```bash
npm install
npm run typecheck    # Strict TypeScript check (tsc --noEmit)
npx vitest run       # Run pure core unit tests in Node
npm run build        # Build loadable MV3 extension into dist/
```

### Load in Chrome
1. Run `npm run build`.
2. Open `chrome://extensions` and enable **Developer mode**.
3. Click **Load unpacked** and select the `dist/` directory.

## License

[MIT](./LICENSE)
