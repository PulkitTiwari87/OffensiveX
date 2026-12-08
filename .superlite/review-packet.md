# Review packet: OffensiveX frontend redesign (2)

Scope: working-tree only, nothing committed, `frontend/dist` NOT rebuilt. Files under `frontend/`: `index.html`, `public/favicon.svg`, `src/` (`App.tsx`, `styles.css`, `Logo.tsx`, `radial.tsx|css`, `charts.tsx|css`, `landing.css`, `mlproof.css`, `mlProof.data.ts`, `pages/Landing.tsx`, `pages/MlProof.tsx`, `pages/Login.tsx`, `pages/Overview.tsx`, tests: `pages.test.tsx`, `radial.test.tsx`, `charts.test.tsx`, `mlproof.test.tsx`), plus `docs/interfaces/dashboard.md` and `.claude/agents/design-reviewer.md`. Backend and `scripts/demo.py` changes in the tree belong to another session and are out of scope.

## What changed
- Signed-out routes: `/` landing, `/login` sign-in, other paths redirect to `/login`; signed in, `/login` redirects to `/`.
- Landing: hero radial map on ILLUSTRATIVE sample data (caption on screen), capability ring, loop diagram, safety statement, honest status table, ML evidence section.
- Overview: radial map of real findings/assets (grouping fallbacks, relative strip length, chords by shared asset then shared assessment), detail drawer, real-data charts under a collapsed "All charts".
- Shell: top header with pill nav, drawer under 900px. New logo and favicon. Warm-ink dark theme and warm-paper light theme tokens.
- No new dependencies; system fonts only; hand-written SVG charts.

## Honesty rules to check
- No invented findings, customers, stats, CVEs or evidence; sample visuals labelled; "no path found" never shown as safe; inferred edges never shown as confirmed; risk scores never set by the UI.
- Landing stat strip: 7 agents, 6 validation checks, 4 finding classes (+2 deep), 3 research models, all taken from repo docs (check against `docs/README.md`, `docs/agents/`, `ML_AI_AUDIT.md`).
- ML evidence numbers come from the Kaggle outputs (run 2026-10-14, fingerprint 85bab2ede1e8…). The CSV vs metrics.json discrepancy is shown, not hidden. Models are experimental and advisory only.
- No credentials in code, docs or fixtures.

## Verified
- `npm run typecheck` clean; `npx vitest run` 87/87; `vite build` OK into a scratch dir.
- Browser review at 1440/768/390 of landing, sign-in, Overview, drawer; rendered text audit found nothing under 12px.

## Not verified
Overview map with more than 3 groups; Assets tab; hover/focus/touch-target states beyond the drawer; reduced-motion off; non-Chromium browsers; light theme (landing and sign-in are dark by design); real backend with a published dist build; sector names hidden below 900px.

## Review ask
Findings only: honesty violations, accessibility defects, routing/auth regressions (signed-out access to app routes), XSS-style rendering of scanned text, test gaps. Tier them.
