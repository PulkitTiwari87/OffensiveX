# OffensiveX trailer: acceptance checklist and report

Built with Hyperframes 0.9.107. Source of truth: `src/trailer.src.html`, expanded by `node build.mjs` into `project/` (16:9) and `project-916/` (9:16). Claims trace to `FACT_SHEET.md`.

## Deliverables (D:\Claude Code\OffensiveX\deliverables\trailer\)

| File | What |
|---|---|
| `out/OffensiveX_trailer_16x9.mp4` | 1920x1080, 30 fps, 40.000 s, H.264, silent |
| `out/OffensiveX_trailer_9x16.mp4` | 1080x1920, 30 fps, 40.000 s, H.264, silent, re-laid out (not cropped) |
| `out/OffensiveX_poster_loop.gif` | 3 s loop of the Scope Guard refusal, 960x540, 15 fps |
| `src/trailer.src.html`, `build.mjs` | single source, build script |
| `project/`, `project-916/` | composition source for each cut (with bundled OFL fonts in `fonts/`) |
| `FACT_SHEET.md` | where each on-screen claim comes from |

## Acceptance checklist

| # | Item | Result | Evidence |
|---|---|---|---|
| 1 | Every number traces to the fact sheet | PASS | 17, 14/1/1/1 (statuses), 0.915, 0.077, 0.003, 32,892 / 2,695 / 29 / 75, 2.5 and /10: see FACT_SHEET.md rows and "As built" table |
| 2 | Limits shown as features | PASS | "ML is advisory. Off by default.", AWS checks MOCKED, PARTIAL/EXPERIMENTAL tags, "Traced from saved plots", "Unit-test example", "Authorized assessments only."; no training curves |
| 3 | Palette matches `frontend/src/styles.css` | PASS | bg #12100d, panel #181511, text #e9e1d3, one neutral tint; severity colours deliberately unused |
| 4 | Refusal visible | PASS | "Refused" under Scope Guard with stop bar, full opacity about 15.5-16.8 s (about 1.3 s hold) |
| 5 | Inferred/potential vs confirmed distinct | PASS with note | solid = Verified, dashed = Potential, legend on screen. The engine emits only these two levels, so `inferred` is not shown. Edge states are schematic (see below) |
| 6 | Runtime 37-43 s | PASS | ffprobe: 40.000 s both cuts |
| 7 | No clipped or overlapping text | PASS | `hyperframes check` 0 errors, 0 layout issues on both cuts; frames inspected. The engines ticker deliberately slides off the frame edges |
| 8 | 9:16 re-laid out | PASS | separate layout (bus list, vertical pipe, stacked charts) |
| 9 | No secrets, real hosts or personal data | PASS | only example.test and 198.51.100.7 (RFC 5737); no repo URL (placeholder) |
| 10 | Text >= 44 px (16:9) / 64 px (9:16) | PASS with 1 deviation | typed scope string is 56 px in 9:16 (a 23-char mono string at 64 px does not fit the safe width) |
| 11 | Contrast >= 4.5:1 | PASS | `check` contrast audit clean |
| 12 | <= 12 words per beat | DEVIATION | see word counts below |
| 13 | Key frames held >= 1.2 s | PASS (see list) | measured from the timeline, below |
| 14 | One deterministic seek-safe timeline | PASS | single paused `gsap.timeline`, no Date/random/network; fonts bundled |

### Key-frame holds (full opacity, from the timeline)

- Authorization chip: in 1.9-2.4 s, held to 3.65 s (about 1.25 s)
- Agent ring complete: about 10.75 s, fades 12.0 s (about 1.25 s)
- Refusal: full about 15.5 s, fades 16.8 s (about 1.3 s)
- Tool statuses: 14 working 18.2 s, MOCKED 19.5, PARTIAL 20.8, EXPERIMENTAL 22.1, all out at 23.6 s (about 1.3 s each; the last 1.5 s)
- Graph + risk 2.5: complete about 27.3 s, held to 30.8 s
- Curves: draw ends about 32.05 s, fade 33.3 s (about 1.25 s); matrix 33.95-35.8 s
- End card: in by 38.2 s, last frame held to 40 s

### Word counts (named deviation, counting every prose word visible at once)

S1 about 7, S2 about 9, S3 ring about 13, S3 pipe about 13, S4 about 9 (more if the drifting engines ticker is counted), S5 about 20, S6 curves about 10, S6 matrix about 11, S7 about 7. S3 and S5 exceed 12; S5 is the densest beat.

## What could not be verified, and was left out

- Test counts (conflicting, superseded numbers in `current-status.md`; suite not run for this task)
- "5 agent runs in about 24 seconds" (no source run found)
- Anthropic provider claims (never run), real-model agent quality (pass mark not met)
- The repo or URL for the end card (placeholder `[repo or URL]` left for you to fill)
- Fonts are SIL OFL (licences in `fonts/`); no stock audio or images used

## Things that look off and were not fixed

1. The attack graph is schematic. Clickjacking is drawn Verified and Data/Code execution Potential to show both levels; it is not a scan result and the frame does not say so (only the risk number is labelled "Unit-test example"). The 2.5 comes from a unit-test case that has no graph edge.
2. The pill reads "Sandboxed engines" (not "Sandboxed") for accuracy.
3. Status words are the repo's own tags (IMPLEMENTED, TESTED, VERIFIED, MOCKED, PARTIAL, EXPERIMENTAL), merged to "14 working: ..." for the first three. "Scaffolded" does not exist in the repo, so it is not used.
4. ROC/PR curves are traced from saved plots (about +/-0.01), clamped to the axes.
5. The logo's ember dot is recoloured neutral to honour the one-tint rule.
6. 9:16 has 36 `outside_safe_zone` warnings (TikTok/Reels/Shorts UI zones). The layout is inside the frame but not tuned to platform overlays.
7. The film is silent (`film_silent` warning). The brief said the ambient bed was optional.
8. Lint warnings about a monolithic composition (file size, track density, nested sections): by design, one source for two layouts.
9. Scope string is 56 px in 9:16 (below the 64 px floor).
10. Word counts exceed 12 in S3 and S5.
