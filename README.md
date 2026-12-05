# PQC Tab Scorer

An on-demand Chrome Manifest V3 extension that audits the active tab's TLS/QUIC connections via Chrome DevTools Protocol (`chrome.debugger`), scores the tab's post-quantum key-exchange readiness (`0–100`), displays a color-coded score on the toolbar badge, and renders a per-origin breakdown in the popup.

## How Scoring Works

Each observed network origin (`hostname:port`) is classified by worst-case protocol and key exchange:

| Tier | Score | Criteria |
| --- | --- | --- |
| **PQC-Ready** | `100` | `TLS 1.3` or `QUIC` with an `MLKEM` key exchange group (e.g., `X25519MLKEM768`) |
| **Classical Modern** | `65` | `TLS 1.3` or `QUIC` without `MLKEM` |
| **Legacy** | `30` | `TLS 1.2` |
| **Insecure** | `0` | `http://`, `ws://`, `TLS 1.0`, `TLS 1.1`, or missing protocol on non-cached responses |

Origins are weighted by highest resource priority (`3x` Document/XHR/Fetch/WebSocket, `2x` Script/Subdocument, `1x` other resources), aggregated into a rounded weighted average, and subject to weakest-link caps:
- Any insecure `Document`, `XHR`, or `Fetch` origin caps the tab score at **`0`**.
- A `classical_modern` main `Document` origin caps the tab score at **`79`**.

See [SPEC.md](./SPEC.md) for the full product specification and scoring rules.

## Project Structure

- `src/core/` — Pure TypeScript data contract (`types.ts`) and scoring engine (`scoring.ts` + `scoring.test.ts`), 100% unit-testable in Node with zero browser/DOM imports.
- `src/background/` — MV3 service worker handling `chrome.debugger` sessions, `chrome.storage.session` persistence, and badge updates.
- `src/popup/` — Vanilla TypeScript + CSS popup UI (`420px`).
- `public/manifest.json` — Chrome Manifest V3 definition (`debugger`, `storage`, `activeTab`).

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
