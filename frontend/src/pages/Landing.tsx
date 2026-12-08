import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Logo, LogoMark } from "../Logo";
import { RadialMap } from "../radial";
import { MlProofSection } from "./MlProof";
import { ToolsSection } from "./ToolsSection";
import "../landing.css";

/** Adds `lp-in` to elements when they scroll into view. Content stays visible without IntersectionObserver. */
function useReveal() {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const root = ref.current;
    if (!root || typeof IntersectionObserver === "undefined") return;
    const els = Array.from(root.querySelectorAll<HTMLElement>("[data-reveal]"));
    root.classList.add("lp-js");
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            e.target.classList.add("lp-in");
            io.unobserve(e.target);
          }
        }
      },
      { threshold: 0.1 },
    );
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);
  return ref;
}

const NAV = [
  ["lp-map", "Map"],
  ["capabilities", "Capabilities"],
  ["tools", "Tools"],
  ["use", "How to use"],
  ["why", "Why"],
  ["evidence", "Evidence"],
  ["safety", "Safety"],
] as const;

/** Which nav section is under a thin band near the top of the viewport. Nothing is marked without IntersectionObserver. */
function useScrollSpy(ids: readonly string[]) {
  const [active, setActive] = useState("");
  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          const id = e.target.id;
          if (e.isIntersecting) setActive(id);
          else setActive((cur) => (cur === id ? "" : cur));
        }
      },
      { rootMargin: "-30% 0px -65% 0px" },
    );
    ids.forEach((id) => {
      const el = document.getElementById(id);
      if (el) io.observe(el);
    });
    return () => io.disconnect();
  }, [ids]);
  return active;
}

// Every answer restates something the rest of the page or the docs already say.
const FAQ: [string, string][] = [
  ["Does it attack the systems it checks?", "No. It reads and reports. The six validation checks are opt-in and repeat the original request to confirm or reject a finding. None of them changes state."],
  ["Can I point it at any website?", "No. Nothing runs without an approved, unexpired authorization and a non-empty scope, and the check fails closed. A target outside that scope is refused."],
  ["Do the trained models change my risk score?", "No. The models are research results, advisory only and off by default. The risk score comes from a fixed formula over severity, confidence, asset criticality and path evidence."],
  ["Are the cloud checks real?", "Not yet. The AWS checks are mocked today. The web, source and network checks are implemented and tested, with the status shown per tool above."],
  ["Do I need the dashboard?", "No. You can sign in to the dashboard or use the command line. Every tool call, from a person or an agent, goes through the Tool Registry and the Scope Guard."],
];

type Tone = "critical" | "high" | "medium" | "low" | "info" | "ok";
const strips = (vals: [number, Tone][]) => vals.map(([value, tone]) => ({ value, tone }));

// Illustrative sample data: class names are real checks, every number is made up.
const MAP_CLASSES = [
  { id: "headers", label: "Missing security headers", count: 9, strips: strips([[3, "medium"], [2, "low"], [4, "info"]]) },
  { id: "cookies", label: "Cookie flags", count: 5, strips: strips([[2, "high"], [3, "medium"]]) },
  { id: "cors", label: "CORS", count: 3, strips: strips([[1, "high"], [2, "medium"]]) },
  { id: "tls", label: "TLS certificate", count: 4, strips: strips([[1, "critical"], [1, "high"], [2, "low"]]) },
  { id: "ports", label: "Open ports", count: 6, strips: strips([[2, "medium"], [4, "info"]]) },
  { id: "cve", label: "CVE match", count: 7, strips: strips([[2, "critical"], [3, "high"], [2, "medium"]]) },
];
const MAP_LINKS = [
  { from: "headers", to: "cookies", weight: 2 },
  { from: "cookies", to: "cors", weight: 1, dashed: true },
  { from: "tls", to: "cve", weight: 2 },
  { from: "ports", to: "cve", weight: 3, dashed: true },
  { from: "cors", to: "tls", weight: 1, dashed: true },
];
const MAP_SATS = [
  { id: "web", label: "Web app", side: "left" as const },
  { id: "api", label: "API", side: "right" as const },
];

const STATS: [string, string, string][] = [
  ["7", "agents", "orchestrated, each with its own toolset"],
  ["6", "validation checks", "opt-in, non-destructive"],
  ["4", "finding classes", "in standard scans, +2 in deep"],
  ["3", "research models", "experimental, advisory only"],
];

const CAPS: [string, string][] = [
  ["Scope Guard", "Default-deny and fail-closed: nothing runs without an approved, unexpired authorization and a non-empty scope."],
  ["Specialised agents", "An orchestrator coordinates Recon, Vulnerability, Investigation, Validation, Attack Graph, Risk and Reporting agents, each limited to its own tools."],
  ["Attack-path graph", "Edges carry an evidence level, confirmed or inferred/potential. A potential path is never shown as a compromise."],
  ["Deterministic risk", "Plain code computes the score from severity, confidence, asset criticality and path evidence. No LLM sets it."],
  ["Evidence-linked findings", "A finding needs at least one evidence item before it can be marked confirmed."],
  ["Reports", "JSON and Markdown, with SARIF export for code-scanning tools."],
];

const STAGES: [string, string][] = [
  ["Authorize scope", "A second person approves the target and its scope, with an expiry. Without that, nothing runs."],
  ["Discover", "Recon and vulnerability agents call tools only through the registry and the scope guard."],
  ["Investigate & validate", "Findings gather evidence. Validation checks are opt-in and non-destructive."],
  ["Report", "Attack paths and risk scores are computed deterministically and exported as JSON or Markdown."],
];

interface FlowStep { t: string; d: string; cmd?: string }
interface FlowLane { name: string; steps: FlowStep[]; decision?: { q: string; yes: string; no: string } }

// Steps follow docs/USER_GUIDE.md and docs/PROJECT_FLOW.md (the executed run).
const FLOW: FlowLane[] = [
  {
    name: "Set up",
    steps: [
      { t: "Start the stack", d: "Database, schema, then the backend.", cmd: "docker compose up -d postgres" },
      { t: "Create a user", d: "There is no default account. An admin creates one.", cmd: "offensivex admin create-user" },
      { t: "Sign in", d: "Use the dashboard at /dashboard/ or the CLI." },
    ],
  },
  {
    name: "Authorize",
    steps: [
      { t: "Add a target", d: "A name and its entry URL." },
      { t: "Submit the scope", d: "Include rules like domain:host@port, an attestation, and an expiry." },
    ],
    decision: { q: "Does a different admin approve it?", yes: "Approved: scans may run", no: "Rejected or expired: edit the scope, resubmit" },
  },
  {
    name: "Scan",
    steps: [
      { t: "Create an assessment", d: "Choose quick, standard or deep. Validation checks are off unless you turn them on." },
      { t: "Run the agents", d: "Recon, vulnerability and investigation agents, through the scope guard." },
      { t: "Map and score", d: "Attack paths and risk scores are computed by plain code." },
    ],
  },
  {
    name: "Act",
    steps: [
      { t: "Review findings", d: "Each one carries evidence and a risk breakdown." },
      { t: "Export a report", d: "JSON or Markdown, plus SARIF for code-scanning tools." },
      { t: "Fix and rescan", d: "Run another assessment to check that the fix held." },
    ],
  },
];

interface Why { who: string; t: string; d: string }
const WHY: Why[] = [
  { who: "Security teams", t: "Testing that stays inside its boundary", d: "Nothing runs without an approved, expiring scope that a second person signed off, and every action lands in an audit log." },
  { who: "Engineering teams", t: "Findings that fit the pipeline", d: "Results export as JSON and Markdown, and as SARIF, CycloneDX, DefectDojo and BloodHound files." },
  { who: "Risk owners", t: "See what chains together", d: "The attack-path graph shows how small gaps could combine, and marks each link as confirmed or only potential." },
  { who: "Anyone reading a score", t: "The same input gives the same score", d: "Risk comes from a fixed formula over severity, confidence and asset context. No LLM sets it, so it can be audited." },
  { who: "Analysts short on time", t: "A way to order the review queue", d: "In the research run, reviewing the top 5% of CVEs ranked by the exploit model found 54% of the ones later listed as exploited. Ranking by CVSS alone found 15%." },
  { who: "Learners and lab owners", t: "A safe place to practise", d: "It checks and reports. It does not exploit anything, and local lab targets are supported." },
];

const LIMITS = [
  "The trained models are research results, off by default, and not yet part of the live scan path.",
  "Model quality is modest: exploit precision is 2.7% at 72% recall.",
  "A path that is not found is not proof that a target is safe.",
  "Cloud checks are tested against a mock only.",
  "It supports a human reviewer. It does not replace one.",
];

const SAFETY = [
  "Default-deny scope: no approved scope, no scan.",
  "Approvals need a second person (separation of duties).",
  "Every tool call goes through the registry and the scope guard.",
  "Actions are written to an audit log.",
  "Validation is opt-in per assessment.",
  "No exploitation.",
];

const polar = (deg: number, r: number) => {
  const a = (deg * Math.PI) / 180;
  return [50 + r * Math.cos(a), 50 + r * Math.sin(a)] as const;
};

/** Four arcs around a circle, each ending in an arrowhead. Stage positions: top, right, bottom, left. */
function LoopArrows() {
  const arcs = [-90, 0, 90, 180].map((start) => {
    const [x1, y1] = polar(start + 22, 38);
    const [x2, y2] = polar(start + 68, 38);
    return `M${x1.toFixed(2)} ${y1.toFixed(2)} A38 38 0 0 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`;
  });
  return (
    <svg className="lp-loop-svg" viewBox="0 0 100 100" aria-hidden="true" focusable="false">
      <defs>
        <marker id="lp-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerUnits="userSpaceOnUse" markerWidth="3" markerHeight="3" orient="auto-start-reverse">
          <path d="M1 1 L9 5 L1 9" className="lp-arrowhead" />
        </marker>
      </defs>
      <circle cx="50" cy="50" r="38" className="lp-hair" />
      {arcs.map((d) => (
        <path key={d} d={d} className="lp-arc" markerEnd="url(#lp-arrow)" />
      ))}
    </svg>
  );
}

export function LandingPage() {
  const ref = useReveal();
  const active = useScrollSpy(NAV.map(([id]) => id));
  const total = MAP_CLASSES.reduce((a, c) => a + c.count, 0);
  return (
    <div className="lp" ref={ref}>
      <a href="#lp-main" className="lp-skip">
        Skip to content
      </a>
      <header className="lp-top">
        <nav className="lp-tabs" aria-label="Page sections">
          {NAV.map(([id, label]) => (
            <a key={id} href={`#${id}`} aria-current={active === id ? "true" : undefined}>
              {label}
            </a>
          ))}
        </nav>
        <Link to="/" className="lp-logo" aria-label="OffensiveX home">
          <Logo size={28} />
        </Link>
        <Link to="/login" className="lp-btn lp-btn-quiet lp-signin">
          Sign in
        </Link>
      </header>

      <main id="lp-main" tabIndex={-1}>
        <section id="lp-map" className="lp-hero" aria-labelledby="lp-h1">
          <span className="lp-plus lp-plus-tl" aria-hidden="true" />
          <span className="lp-plus lp-plus-tr" aria-hidden="true" />
          <span className="lp-plus lp-plus-bl" aria-hidden="true" />
          <span className="lp-plus lp-plus-br" aria-hidden="true" />
          <h1 id="lp-h1" className="lp-h1">
            Know what an attacker could reach next.
          </h1>
          <div className="lp-map">
            <RadialMap
              classes={MAP_CLASSES}
              links={MAP_LINKS}
              satellites={MAP_SATS}
              centerLabel="sample findings"
              centerValue={total}
              ariaLabel="Illustrative radial map of finding classes: missing security headers, cookie flags, CORS, TLS certificate, open ports and CVE match, with sample severity strips and links between related classes."
              illustrative
            />
          </div>
          <div className="lp-hero-foot">
            <div className="lp-intro">
              <p>
                Authorized testing only: default-deny scope, every finding tied to evidence, every path mapped, risk
                computed by plain code.
              </p>
              <div className="lp-intro-actions">
                <Link to="/login" className="lp-btn lp-btn-primary">
                  Sign in to the console
                </Link>
                <a href="#capabilities">Explore the map</a>
                <a href="#how">How it works</a>
              </div>
            </div>
            <dl className="lp-stats" aria-label="Documented facts">
              {STATS.map(([n, l, note]) => (
                <div key={l}>
                  <dt>
                    <span className="lp-stat-n">{n}</span> {l}
                  </dt>
                  <dd>{note}</dd>
                </div>
              ))}
            </dl>
          </div>
        </section>

        <section id="capabilities" className="lp-section" aria-labelledby="lp-cap">
          <div className="lp-wrap">
            <h2 id="lp-cap" className="lp-h2" data-reveal>
              Six parts, one boundary.
            </h2>
            <div className="lp-ring" data-reveal>
              <svg className="lp-ring-svg" viewBox="0 0 100 100" aria-hidden="true" focusable="false">
                <circle cx="50" cy="50" r="38" className="lp-hair" />
                <circle cx="50" cy="50" r="23" className="lp-hair lp-hair-faint" />
              </svg>
              <div className="lp-ring-mark" aria-hidden="true">
                <LogoMark size={72} />
              </div>
              <ol className="lp-ring-list" aria-label="Capabilities">
                {CAPS.map(([t, d], i) => (
                  <li key={t} className={`lp-node lp-node-${i}`}>
                    <span className="lp-node-i" aria-hidden="true">{String(i + 1).padStart(2, "0")}</span>
                    <h3>{t}</h3>
                    <p>{d}</p>
                  </li>
                ))}
              </ol>
            </div>
          </div>
        </section>

        <section id="how" className="lp-section" aria-labelledby="lp-how">
          <div className="lp-wrap">
            <h2 id="lp-how" className="lp-h2" data-reveal>
              How it works
            </h2>
            <div className="lp-loop" data-reveal>
              <LoopArrows />
              <div className="lp-loop-centre" aria-hidden="true">
                <LogoMark size={44} />
              </div>
              <ol className="lp-loop-list" aria-label="Stages">
                {STAGES.map(([t, d], i) => (
                  <li key={t} className={`lp-stage lp-stage-${i}`}>
                    <span className="lp-stage-n" aria-hidden="true">{i + 1}</span>
                    <h3>{t}</h3>
                    <p>{d}</p>
                  </li>
                ))}
              </ol>
            </div>
          </div>
        </section>

        <ToolsSection />

        <section id="use" className="lp-section" aria-labelledby="lp-use">
          <div className="lp-wrap">
            <h2 id="lp-use" className="lp-h2" data-reveal>
              How to use it, step by step
            </h2>
            <p className="lp-lead" data-reveal>
              Four stages, read left to right. On a narrow screen they stack top to bottom. Commands and screens are the ones in the user guide.
            </p>
            <ol className="lp-flow" aria-label="Usage flowchart" data-reveal>
              {FLOW.map((lane, li) => (
                <li key={lane.name} className="lp-lane">
                  <h3 className="lp-lane-h">
                    <span className="lp-lane-n" aria-hidden="true">{li + 1}</span>
                    {lane.name}
                  </h3>
                  <ol className="lp-steps">
                    {lane.steps.map((s) => (
                      <li key={s.t} className="lp-fstep">
                        <h4>{s.t}</h4>
                        <p>{s.d}</p>
                        {s.cmd && <code>{s.cmd}</code>}
                      </li>
                    ))}
                    {lane.decision && (
                      <li className="lp-decision">
                        <div className="lp-diamond">{lane.decision.q}</div>
                        <p className="lp-yes"><b>Yes</b> {lane.decision.yes}</p>
                        <p className="lp-no"><b>No</b> {lane.decision.no}</p>
                      </li>
                    )}
                  </ol>
                </li>
              ))}
            </ol>
            <p className="lp-flow-foot" data-reveal>
              After a fix, go back to stage 3 and run another assessment. The new findings show whether the fix held.
            </p>
          </div>
        </section>

        <section id="why" className="lp-section" aria-labelledby="lp-why">
          <div className="lp-wrap">
            <h2 id="lp-why" className="lp-h2" data-reveal>
              Why it is useful in practice
            </h2>
            <p className="lp-lead" data-reveal>
              In the executed lab run, five agent runs finished in about 24 seconds and produced three evidence-backed findings with a JSON and Markdown report.
            </p>
            <ul className="lp-why" data-reveal>
              {WHY.map((w) => (
                <li key={w.t}>
                  <span className="lp-why-who">{w.who}</span>
                  <h3>{w.t}</h3>
                  <p>{w.d}</p>
                </li>
              ))}
            </ul>
            <div className="lp-limits" data-reveal>
              <h3>Where it does not help yet</h3>
              <ul>
                {LIMITS.map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        <div id="evidence" className="lp-evidence">
          <MlProofSection />
        </div>

        <section id="safety" className="lp-section" aria-labelledby="lp-safe">
          <div className="lp-wrap lp-safety">
            <h2 id="lp-safe" className="lp-h2 lp-statement" data-reveal>
              Built for authorized testing only.
            </h2>
            <ul className="lp-list" data-reveal>
              {SAFETY.map((t) => (
                <li key={t}>{t}</li>
              ))}
            </ul>
          </div>
        </section>

        <section id="faq" className="lp-section" aria-labelledby="lp-faq">
          <div className="lp-wrap lp-faq-wrap">
            <h2 id="lp-faq" className="lp-h2" data-reveal>
              Questions people ask first
            </h2>
            <div className="lp-faq" data-reveal>
              {FAQ.map(([q, a]) => (
                <details key={q} name="lp-faq">
                  <summary>{q}</summary>
                  <p>{a}</p>
                </details>
              ))}
            </div>
          </div>
        </section>

        <section className="lp-section lp-final" aria-labelledby="lp-final">
          <div className="lp-wrap" data-reveal>
            <h2 id="lp-final" className="lp-h2">
              Ready to look at your own authorized targets?
            </h2>
            <Link to="/login" className="lp-btn lp-btn-primary">
              Sign in to the console
            </Link>
          </div>
        </section>
      </main>

      <footer className="lp-footer">
        <div className="lp-wrap">
          <p className="lp-wordmark" aria-hidden="true">
            OffensiveX
          </p>
          <div className="lp-foot-in">
            <span>OffensiveX — authorized security testing only</span>
            <nav className="lp-foot-links" aria-label="Footer">
              <Link to="/login">Sign in</Link>
              <a href="#capabilities">Capabilities</a>
              <a href="#safety">Safety</a>
            </nav>
          </div>
        </div>
      </footer>
    </div>
  );
}
