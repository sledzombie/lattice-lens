# AGENTS.md

Chrome Manifest V3 extension built with Vite, strict TypeScript, and Vitest.
For product requirements and scoring rules, read `SPEC.md`.

## Commands (All Non-Interactive)
Use `npm` only (do not introduce `pnpm` or `yarn` lockfiles).
- Typecheck: `npm run typecheck` (`tsc --noEmit`)
- Unit tests (all): `npx vitest run`
- Unit tests (single file): `npx vitest run src/core/scoring.test.ts`
- Build extension: `npm run build` (must emit a loadable `dist/` with `manifest.json`)

Never run `vitest` in watch mode or `vite` dev server—commands must exit cleanly.

## Architecture Invariants
- `src/core/`: Pure TypeScript only. **Zero** `chrome.*`, `window`, or DOM imports. Must be 100% unit-testable in Node.
- `src/background/`: Ephemeral MV3 service worker. Never rely on in-memory globals across events—persist tab audit state to `chrome.storage.session`.
- `src/popup/`: Vanilla TypeScript + CSS only. Do not add React, Tailwind, or external UI frameworks.
- `src/core/types.ts`: Shared contract between background and popup. Do not modify without explicit approval.
- Strict TypeScript: No `any` and no `@ts-ignore`.

## Workflow & Verification
1. Propose a brief implementation plan before editing files for a new milestone.
2. Add or update unit tests in `src/core/*.test.ts` alongside any logic change.
3. Before reporting completion, run `npm run typecheck && npx vitest run && npm run build` and fix any failures.
4. Keep diffs focused on the current milestone. If a requirement is ambiguous or a shared type needs to change, stop and ask instead of guessing.
