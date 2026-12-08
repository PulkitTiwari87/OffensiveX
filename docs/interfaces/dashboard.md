# Dashboard

Status: **IMPLEMENTED** (P15) — `frontend/` (React + TypeScript strict + Vite, per ADR-001; React Router; plain CSS). UI redesigned twice onto a token-based design system (shared components in `src/ui.tsx`, tokens in `src/styles.css`); the second redesign (warm-ink palette, top-header shell, radial Overview, public landing page) is working-tree only and **not yet published to `frontend/dist`**; no new dependencies.
Related: [api.md](api.md) · [cli.md](cli.md) · [../security/access-control.md](../security/access-control.md)

## Run it

```bash
cd frontend && npm ci && npm run build      # outputs frontend/dist
cd ../backend && uvicorn offensivex.main:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000/dashboard/
```

The backend serves `frontend/dist` at `/dashboard` (override with `OFFENSIVEX_DASHBOARD_DIR`; no build → no mount, the API runs as before). One origin means the HttpOnly `SameSite=Strict` session cookie works with no CORS. `npm run dev` (port 5173, proxies `/api` to 8000) is for UI development.

## Pages

| Page | Shows | Source |
|---|---|---|
| Overview | assessment/finding counts, recent assessments, LLM/config notice | `GET /overview`, `/system/status` |
| Targets / target detail | targets with entry points; authorizations with every scope rule (host, port, include/exclude; approve/reject for admins); submit scope; create assessment | `/targets`, `/targets/{id}/authorizations` |
| Assessments / detail | status, agent runs with failure reasons, start, cancel (also while running), live refresh while running, findings, assets, attack paths, activity (agent, tool and asset events), reports | `/assessments*` |
| Findings / detail | filter by status/severity/assessment, sortable; evidence (as inert text), risk score and breakdown, analyst override | `/findings*` |
| Report | Summary view (counts, findings by importance, remediation, coverage gaps; built from the stored JSON, text only), Markdown / JSON as text, download | `/reports/{id}` |
| Audit | audit log with client-side search over the loaded entries and the server `action` filter (admin only; others get the server's 403 message) | `/audit-log` |
| System | environment, LLM provider/model (never keys or URLs), private-target and self-approval switches with warnings, session lifetime | `GET /system/status` |

Shell and interaction rules: sticky top header with pill navigation (drawer below 900 px), breadcrumbs, skip link; dark workspace with a light theme that follows the OS setting; severity and status are always icon + text, never colour alone; wide tables become labelled rows below 720 px; `prefers-reduced-motion`, `prefers-reduced-transparency` and `prefers-contrast` are honoured. Consequential actions (approve/reject scope, start/cancel assessment, finding override) ask for confirmation in a focus-trapped dialog and show a toast on success; server refusals stay visible inline. Search boxes filter the data already loaded; status/severity filters are sent to the server.

Every view is persisted state: empty states say so (e.g. "No attack paths were derived. This does not mean the target is safe"), nothing is sample data.

## Landing, sign-in and Overview (second redesign)

- **Signed out:** `/` is a public landing page (`src/pages/Landing.tsx`); `/login` is the sign-in form; any other path redirects to `/login`. Signed in, `/login` redirects to `/`.
- **Landing:** hero radial map built from **illustrative sample data, labelled on screen as such**; capability ring, four-stage loop diagram, and safety statement. The per-component status table ("what exists today") was removed from the landing page on 2026-12-07 at the owner's request; status lives in docs/roadmap/current-status.md. The stat strip counts (agents, validation checks, finding classes, research models) come from the repository docs, not from scans. An "Evidence" section (`src/pages/MlProof.tsx`, data in `src/mlProof.data.ts`) shows the research-model results from the Kaggle runs (regression MAE vs a dummy baseline, macro-F1, per-year error, exploit PR-AUC vs chance, permutation importance), with caveats and provenance. The models are experimental and advisory; they never set a risk score.
- **Overview:** a radial map of the signed-in data (findings grouped by title prefix, or by the text after the colon, `affected_component`, `source` or severity when there are fewer than 3 prefixes; at most 10 sectors plus "Other"). Strip length is relative to the highest risk score shown. Chords join groups that share an asset, else a shared assessment; if neither exists no chords are drawn and the page says so. Findings/Assets tabs, a sector detail drawer, a stat strip and recent assessments. Further real-data charts sit under a collapsed "All charts" section (`src/charts.tsx`): risk histogram, severity by status, activity timeline, top assets, findings per assessment, coverage. Every chart has a text equivalent and an aria-label; empty data shows an empty state, never sample numbers.
- Charts are hand-written SVG (no chart library). Fonts are system fonts only; nothing is fetched from outside the origin. Motion is gated by `prefers-reduced-motion`.

## Security

- Login goes through `POST /auth/login`; the cookie is HttpOnly so scripts cannot read it. The CSRF token is held in memory only and re-fetched from `/auth/me` after a reload; it is sent as `X-CSRF-Token` on every mutation.
- Nothing is written to `localStorage`/`sessionStorage` (tested). Passwords are cleared from the form after submit.
- Hiding controls by role (`capabilities()` in `src/auth.tsx`) is display only. The server enforces every permission; a rejected action surfaces the server's message.
- Evidence and report text come from scanned targets and are rendered with React text nodes / `<pre>`, never as HTML.

## Verified

- `npm run typecheck`, `npm test` (21 tests: API client incl. CSRF/storage/error mapping, login, role-based controls, authorization view, assessment failure/launch, findings sort/empty/inert evidence), `npm run build` — also replayed from a clean `npm ci` copy, matching the CI `frontend` job.
- `backend/tests/integration/test_dashboard_api.py` — the API contracts above, static mount with and without a build.
- Driven in a browser against a real backend and PostgreSQL: sign-in, overview, target detail with port-level scope, creating an assessment and pressing **Start run** (real Gemini pipeline, live progress, 3 findings), assessment detail with a recorded provider failure, results consistent with the CLI.

## Not built / limits

Redesign verification (honest scope): after the redesign, `npm run typecheck`, `npm test` (29 tests, incl. confirm dialogs, search, tabs, system page, shell navigation) and `npm run build` pass, and the production build was inspected in the browser pane at desktop and phone widths against a **local mock API with synthetic data** (layout, drawer, stacked tables, dialog, no horizontal overflow). It has **not** yet been re-driven against the real backend after the redesign. No ESLint is configured in this project. The Targets list has no per-target scope/authorization status because `GET /targets` does not return one (would need a backend field), and there is no global Reports list because reports are only listed per assessment. The Stitch MCP produced one screen (Overview) and a design system; later screens timed out, so the remaining layouts follow that shell.

The assessment detail draws attack paths as a graph from their real `hops` (cytoscape 3.35.0; line style and edge text mark unconfirmed levels): covered by component tests, **not yet viewed in a browser**. CVE matches show their CVE fields and caveat on the finding. No user-management page; no SSE (polling every 3 s); no browser E2E suite (component tests with a stubbed `fetch`, plus the manual browser run above); accessibility checked by role/label queries in tests only, not with an audit tool.

Second-redesign verification (honest scope): `npm run typecheck` and `npm test` (87 tests, incl. landing/redirect routing, radial map grouping, charts, ML evidence) pass and `vite build` succeeds into a scratch directory. The landing, sign-in, Overview and navigation drawer were reviewed in a browser at 1440/768/390 px against the local dev server with the demo data (a rendered-text audit found nothing under 12 px). **Not verified:** the Overview map with more than 3 groups (label collisions at 10 sectors), the Assets tab, hover/focus/touch-target states beyond the drawer, reduced-motion off, browsers other than Chromium, a light theme on the landing page (it is dark by design), and a re-run against the real backend with a published `dist` build. Below 900 px the map hides sector names (they show in the detail drawer). The `docs/roadmap/current-status.md` labels were not changed.
