# SPEC.md — Lattice Lens (Chrome MV3 Extension)

## 1. Overview
An on-demand Chrome Manifest V3 extension that audits the active tab's TLS/QUIC connections via `chrome.debugger` (Chrome DevTools Protocol), scores the tab's post-quantum readiness, displays a color-coded numeric score on the toolbar badge, and shows a per-origin breakdown in the popup.

## 2. Shared Data Contract (`src/core/types.ts`)
Lock these types before building the background worker or popup UI:

- `CryptoTier`: `'pqc_ready' | 'classical_modern' | 'legacy' | 'insecure'`
- `StatusColor`: `'green' | 'yellow' | 'red'`
- `RawConnectionEvent`:
  - `url: string`
  - `resourceType: string` (CDP `Network.ResourceType`, e.g., `'Document'`, `'XHR'`, `'Fetch'`, `'Script'`, `'Image'`)
  - `fromCache: boolean` (`fromDiskCache || fromMemoryCache`)
  - `protocol?: string` (from `response.securityDetails.protocol`, e.g., `'TLS 1.3'`, `'TLS 1.2'`, `'QUIC'`)
  - `keyExchangeGroup?: string` (from `response.securityDetails.keyExchangeGroup`, e.g., `'X25519MLKEM768'`, `'X25519'`)
  - `cipher?: string` (from `response.securityDetails.cipher`)
  - `certSubject?: string` (from `response.securityDetails.subjectName`)
  - `certDomains?: string[]` (up to 3 unique root domains extracted from `response.securityDetails.sanList`)
- `OriginScore`:
  - `origin: string` (`hostname:port`, e.g., `cloudflare.com:443` or `example.com:80`)
  - `tier: CryptoTier`
  - `baseScore: number`
  - `weight: number` (highest resource weight seen for this origin)
  - `protocol: string`
  - `keyExchangeGroup: string`
  - `cipher: string`
  - `requestCount: number`
  - `resourceTypes?: string[]` (unique CDP resource types observed on this origin)
  - `certSubject?: string`
  - `certDomains?: string[]`
- `AuditResult`:
  - `tabId: number`
  - `pageUrl: string`
  - `auditedAt: number` (epoch ms)
  - `status: 'idle' | 'auditing' | 'complete' | 'error'`
  - `errorMessage?: string`
  - `overallScore: number` (0–100, rounded integer)
  - `statusColor: StatusColor`
  - `capApplied?: string` (human-readable reason if a weakest-link cap lowered the score)
  - `scoreMode?: 'static' | 'dynamic'` (defaults to `'static'`; `'dynamic'` when adjusted by a configured cloud model)
  - `scoreSummary?: string` (optional 1-sentence rationale in dynamic mode, or fallback note if cloud scoring failed)
  - `originMeta?: Record<string, OriginAttribution>` (optional owner + purpose classification per origin in dynamic mode)
  - `origins: OriginScore[]`
- `OriginRole`: `'primary' | 'auth_payment' | 'api' | 'telemetry' | 'tracker_ads' | 'cdn_static' | 'other'`
- `OriginAttribution`: `{ owner: string; role: OriginRole }`

## 3. Scoring Rules (`src/core/scoring.ts`)

### Filtering & Deduplication
- Ignore non-network URLs (`chrome://`, `chrome-extension://`, `data:`, `blob:`, `about:`).
- Ignore events where `fromCache === true` and `protocol` is missing, and ignore `https:`/`wss:` CDP events where Chrome omits `securityDetails` without flagging `securityState` as `insecure` or `insecure-broken`.
- Deduplicate by `origin` (`hostname:port`; default `443` for `https:`/`wss:`, `80` for `http:`/`ws:`).
- If multiple requests hit the same origin:
  - Increment `requestCount`.
  - Keep the **highest** `weight` observed for that origin.
  - Keep the **lowest** `baseScore` observed for that origin (worst-case connection wins).

### Per-Origin Classification
1. **Insecure (`0`):** `http://` or `ws://` URL, OR `protocol` is `TLS 1.0` / `TLS 1.1` / missing on a non-cached response.
2. **Legacy (`30`):** `protocol` is `TLS 1.2`.
3. **PQC-Ready (`100`):** `protocol` is `TLS 1.3` or `QUIC` AND `keyExchangeGroup` contains `MLKEM` (case-insensitive, e.g., `X25519MLKEM768`, `SecP384r1MLKEM1024`).
4. **Classical Modern (`65`):** `protocol` is `TLS 1.3` or `QUIC` AND `keyExchangeGroup` does not contain `MLKEM`.

### Resource Weights
- **3x:** `Document`, `XHR`, `Fetch`, `WebSocket`
- **2x:** `Script`, `Subdocument`
- **1x:** `Image`, `Stylesheet`, `Font`, `Media`, and all other types

### Tab Aggregation & Weakest-Link Caps
1. Compute weighted average: `round(sum(origin.baseScore * origin.weight) / sum(origin.weight))`.
2. Apply weakest-link caps:
   - If **any** origin with a `Document`, `XHR`, or `Fetch` request is `insecure` (0) → cap `overallScore` at **`0`** (`capApplied: "Plaintext or insecure primary/API origin"`).
   - Else if the **main `Document` origin** is `legacy` (30) → cap `overallScore` at **`49`** (`capApplied: "Main document uses legacy TLS 1.2"`).
   - Else if the **main `Document` origin** is `classical_modern` (65) → cap `overallScore` at **`79`** (`capApplied: "Main document lacks PQC key exchange"`).
3. Map final `overallScore` to `StatusColor`:
   - `green`: 80–100 (PQC-ready)
   - `yellow`: 50–79 (Classical modern / mixed)
   - `red`: 0–49 (Legacy or insecure)
4. If zero valid network origins were observed, return `overallScore: 0`, `statusColor: 'red'`, `origins: []`.

## 4. Background Service Worker (`src/background/`)
- Permissions: `"debugger"`, `"storage"`, `"activeTab"`.
- On `START_AUDIT` message for `tabId`:
  1. Persist `status: 'auditing'` to `chrome.storage.session` under key `audit_${tabId}`.
  2. Attach `chrome.debugger.attach({ tabId }, '1.3')`.
  3. Send `Network.enable`, `Target.setAutoAttach` (flattened auto-attach for cross-origin `iframe` and `worker` child targets, enabling `Network` on each attached child session and recursing on nested iframes), and `Page.reload({ ignoreCache: true })`.
  4. Listen to `Network.responseReceived` across main and child sessions (mapping child-session `Document` responses to `Subdocument`) and `Network.webSocketCreated` (recording `ws://` directly as insecure `WebSocket` and running a lightweight pre-detach `GET` TLS probe inside the tab for `wss://`-only origins lacking prior HTTPS `securityDetails`), map to `RawConnectionEvent`, and accumulate per-tab events in `chrome.storage.session`.
  5. Auto-finish and detach `chrome.debugger` after **3 seconds of network quiet** (or a **15-second hard timeout**), or immediately on `STOP_AUDIT`.
  6. Compute `AuditResult` via `src/core/scoring.ts`, save to `chrome.storage.session`, and update toolbar badge with the numeric `overallScore` (e.g., `100`, `65`, `0`) and background color:
     - `green`: `#16a34a`
     - `yellow`: `#d97706`
     - `red`: `#dc2626`
- Always detach `chrome.debugger` cleanly on errors, `chrome.tabs.onRemoved`, or `chrome.debugger.onDetach`.

## 5. Popup UI (`src/popup/`)
- Width: `420px`, clean vanilla HTML/CSS/TS.
- On open, query the active tab and read `audit_${tabId}` from `chrome.storage.session`.
- States:
  - **Idle:** "Audit Tab" button + brief note that the tab will reload with cache bypassed.
  - **Auditing:** Spinner + "Auditing connections…" + "Stop" button.
  - **Complete:** One single color-coded score pill (e.g., `PQC Ready · 96 / 100`, `Classical · 65 / 100`, `Legacy / Insecure · 30 / 100`, showing **Static** when AI is off or **Dynamic** when OpenRouter is configured via the header **AI** drawer using `optional_host_permissions` pinned to `https://openrouter.ai/*`), optional `capApplied` warning banner, optional 1-sentence dynamic score rationale, "Re-Audit" button, and a scrollable list of `origins` sorted by **lowest `baseScore` first** (then highest `weight`), with a color-coded dot per row matching its tier and subtle inline `Owner · Role` tags in dynamic mode. When OpenRouter is enabled, a segmented **Origins | Ask AI** tab switcher lets the user ask follow-up questions grounded in the tab's audit data and scoring rules (persisted per audit under `chat_${tabId}` in `chrome.storage.session`, with optional OpenRouter web search).
  - **Error:** Clear error message (e.g., cannot audit `chrome://` pages) + "Retry" button.

## 6. Non-Goals (Out of Scope for v1)
- No background/passive auditing without clicking "Audit Tab".
- No certificate chain / signature algorithm scoring (focus strictly on key exchange & protocol).
- No persistent history across browser restarts (`chrome.storage.session` only).
- No options page, CSV/JSON export, or dark-mode toggle.