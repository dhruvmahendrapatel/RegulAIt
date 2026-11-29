# Third-party runtime dependencies of the web app

Every runtime dependency added to `apps/web` is listed here with its exact version, its licence and why it is
here. Only MIT, Apache-2.0, BSD or ISC licences are accepted. Everything is bundled by the build: nothing is
fetched from a CDN or any other network location at run time, so the UI works air-gapped.

| Package | Version | Licence | Why |
|---|---|---|---|
| `react-router-dom`, `react-router` | 7.18.5 | MIT | Existing app routing; the data router and `useBlocker` guard intake links, programmatic navigation and Back/Forward (X13). Bundled locally. Licence verified against installed manifests and npm metadata on 2026-10-06; [upstream](https://github.com/remix-run/react-router). |
| `@xyflow/react` | 12.12.0 | MIT | Renders the run graph (ADR-0173 batch 2b): nodes, edges, pan and zoom, keyboard focus. Lazy-loaded with the graph, so it is not in the main bundle. Transitive: `@xyflow/system` (MIT), `zustand` (MIT), `classcat` (MIT), `use-sync-external-store` (MIT), `d3-zoom`, `d3-drag`, `d3-selection`, `d3-transition`, `d3-interpolate`, `d3-color`, `d3-dispatch`, `d3-ease`, `d3-timer` (ISC); `@types/d3-drag`, `@types/d3-interpolate`, `@types/d3-selection`, `@types/d3-transition`, `@types/d3-zoom` (MIT, type declarations only, nothing at run time). Its stylesheet is imported from the package and bundled into the lazy chunk. |
| `@dagrejs/dagre` | 3.1.3 | MIT | Computes the run graph's left-to-right layered layout. Transitive: `@dagrejs/graphlib` (MIT). |
| `recharts` | 3.10.1 | MIT | Draws the Monitoring page's series charts and dashboard panels (ADR-0173 batch 2c; new dashboards only, the existing hand-written charts are a later replacement item). SVG, keyboard layer off in favour of a data table under every chart, colours from tokens. Transitive: `react-redux` 9.3.0, `redux` 5.0.1, `redux-thunk` 3.1.0, `reselect` 5.2.0, `immer` 11.1.21, `es-toolkit` 1.52.0, `eventemitter3` 5.0.4, `decimal.js-light` 2.5.1, `tiny-invariant` 1.3.3, `clsx` 2.1.1, `use-sync-external-store` (MIT); `victory-vendor` 37.3.6 (MIT AND ISC, vendored d3 modules); `d3-array`, `d3-format`, `d3-path`, `d3-scale`, `d3-shape`, `d3-time`, `d3-time-format`, `internmap` (ISC). |
| `react-is` | 18.3.1 | MIT | recharts' peer dependency, pinned to the app's React 18 line (the auto-installed 19.x would misread React 18 elements). |
| `@simplewebauthn/browser` | 14.0.0 | MIT | The browser half of passkeys (ADR-0186 A/B): `startRegistration` / `startAuthentication` wrap `navigator.credentials.create/get` with the base64url encoding the server library expects, instead of hand-written ArrayBuffer conversion. Released 2026-09-02. No dependencies; bundled by the build, no CDN, works air-gapped. Added by the batch-4 foundation; the screens that use it are slices A/B and Codex's. |
| `lean-qr` | 2.7.4 | MIT | Draws the QR code of the otpauth URI on both MFA enrolment screens (`src/ui/TotpQrCode.tsx`), so an authenticator app can scan it instead of the key being typed. Used as `generate` plus `toSvgPath` from `lean-qr/extras/svg`: the modules become an inline SVG path in React, so no image, data: URL or canvas is created and the secret never leaves the page. Chosen under ADR-0176 over `uqr` 0.1.3 (MIT, zero dependencies, but one release in 2026 after none since 2023), `qrcode` 1.5.4 (MIT, last release 2024-08, three dependencies including `yargs`), `qrcode.react` 4.2.0 (ISC, last release 2024-12) and `qrcode-generator` 2.0.4 (MIT, last release 2025-08, 555 kB unpacked): lean-qr is the only candidate with regular releases (six since 2025-12, latest 2026-09-07). No dependencies, no install scripts, no network code; no advisory in OSV or the npm advisory database on 2026-10-08. Bundled by the build, works air-gapped. |
| `react-error-boundary` | 6.1.6 | MIT | The error boundary around the signed-in screens (`src/shell/RouteError.tsx`, ADR-0196 U4): a screen whose chunk fails to load, or that throws, shows a recovery panel inside the shell instead of the router's developer page. Its `resetKeys` clears the boundary when the path changes. Chosen under ADR-0176 over a hand-written class. Released 2026-09-20; no dependencies, no install scripts, no network code; bundled by the build, works air-gapped. |
| `react` / `react-dom` | 18.3.1 | MIT | The UI framework and its DOM renderer (`src/main.tsx` and every view). Bundled; no network. |
| `@tanstack/react-query` | 5.108.1 (lockfile; `^5.108.0`) | MIT | Server-state fetching and caching for every view (`src/App.tsx`, `SessionContext.tsx`). Bundled; it calls only our own API. |

## Test-only development dependencies (never shipped)

These run only in the browser test suites (`apps/web/e2e`, Playwright). Nothing in `src/` or the Vite config imports
them, so they are not bundled into the shipped web build (checked: no match for `axe-core` in `apps/web/dist` after
`pnpm --filter @regulait/web build`). A licence outside the allow-list above is accepted here only on that condition.

| Package | Version | Licence | Why |
|---|---|---|---|
| `@axe-core/playwright` | 4.14.0 | MPL-2.0 | Runs automated accessibility checks inside the Playwright specs. Exception: MPL-2.0 is not on the shipped-code allow-list; it is used only in browser test runs and never bundled into the shipped web build. Transitive: `axe-core` 4.14.1 (MPL-2.0, the same exception and the same test-only use). Released 2026-10-15 (axe-core 4.14.1: 2026-11-16). |
| `web-vitals` | 6.2.3 | Apache-2.0 | The enterprise UI harness's performance bar (ADR-0196): `e2e/enterprise/perf.ent.spec.ts` injects its IIFE build into the page under test to measure LCP and INP per screen. Never imported by `src/`, so never bundled. No dependencies. Released 2026-10-05. |
| `size-limit`, `@size-limit/file` | 14.3.0 | MIT | Enforces the JS and CSS bundle-size ceilings in `.size-limit.json` on the production build (ADR-0196), gzip sizes per entry and lazy chunk. Chosen under ADR-0176 over a hand-written gzip script; the `file` plugin only reads built files (no bundler, no network). Transitive: `lilconfig` (MIT), `nanospinner` (MIT), `picocolors` (ISC). Released 2026-10-07. |
| `parseBytes` from `size-limit` 14.2.0 `bytes.js` (copied code) | copied from 14.2.0; installed `size-limit` is 14.3.0 (lockfile) | MIT, (c) Andrey Sitnik | Ten lines copied into `scripts/ui-enterprise-baseline.mjs` so the bundle-ceiling guard reads a `limit` exactly as size-limit enforces it (kB = 1000 B). size-limit's `exports` map does not expose `bytes.js`, and `bytes` reads kB as 1024 (ADR-0176 §4 exception). A drift test in `scripts/ui-enterprise-harness.test.mjs` compares the copy with the installed size-limit's own function. |
| `postcss` | 8.5.33 | MIT | Parses `src/**/*.css` for the design-token ratchet (`scripts/preflight-ui-tokens.mjs`, ADR-0196). Already in the tree as vite's CSS parser; pinned here as a direct dev dependency at the same version. Chosen under ADR-0176 over a regex scan of CSS. `stylelint` 17.16.0 was tried first and dropped: its globbing dependencies bring in `braces` 3.0.3 (GHSA-vfj7-8cjw-p6xm, high, no fixed release). Transitive: `nanoid` (MIT), `picocolors` (ISC), `source-map-js` (BSD-3-Clause). |

## Build tools (never shipped)

These run only during `vite build` and the dev server. The production image installs `--prod` dependencies alone,
and `scripts/security-runtime-contents.mjs` fails the image scan if any of them is in its store.

| Package | Version | Licence | Why |
|---|---|---|---|
| `vite` | 8.3.8 | MIT | Builds and serves the SPA (`vite.config.ts`). Since vite 8 it bundles with `rolldown` instead of rollup and esbuild. Its only output is our own code, split into hashed chunks under `dist/assets`. |
| `@vitejs/plugin-react` | 6.3.0 | MIT | The JSX transform and React Fast Refresh for vite 8 (the 4.x line does not support vite 8). |
| `rolldown` | 1.2.19 (lockfile, through vite) | MIT | vite 8's bundler. It ships native bindings (`@rolldown/binding-*`, MIT), and only the binding for the build host's platform is installed. Transitive: `@oxc-project/runtime`, `@oxc-project/types`, `@rolldown/pluginutils` (all MIT). |
| `lightningcss` | 1.33.0 | MPL-2.0 | vite 8's default CSS minifier. Exception: MPL-2.0 is not on the shipped-code allow-list. It is accepted here because it is a build-time tool and none of its source files are copied into `dist`. Its output is our own CSS, minified. It would lower `light-dark()` to `--lightningcss-light`/`--lightningcss-dark` custom properties for older browsers, but nothing in our CSS uses `light-dark()` today (theming uses `prefers-color-scheme` and `data-theme`). It ships native bindings (`lightningcss-<platform>`, MPL-2.0). |
