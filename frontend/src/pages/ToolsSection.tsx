import { useState } from "react";

type Level = "passive" | "low" | "medium";
type Cat = "recon" | "web" | "source" | "cloud" | "match";

interface Tool {
  name: string;
  what: string;
  engine: string;
  cat: Cat;
  level?: Level;
  status: string;
  deepOnly?: boolean;
}

// Names, engines, intrusiveness and status come from the adapters in backend/src/offensivex/tools/adapters and
// docs/tools/tool-registry.md. Status words follow docs/Guardrail.md section 7. Nothing here is a claim beyond them.
const TOOLS: Tool[] = [
  { name: "dns_resolution", what: "Resolves the host and checks every returned address against the scope.", engine: "Python standard library", cat: "recon", level: "passive", status: "IMPLEMENTED" },
  { name: "http_probe", what: "One GET to read the status, headers and server banner. Resolves once and pins the address.", engine: "Standard library socket + ssl", cat: "recon", level: "low", status: "IMPLEMENTED" },
  { name: "nmap_connect_scan", what: "TCP connect scan to list open ports. No service or version detection.", engine: "Nmap, in the sandbox", cat: "recon", level: "medium", status: "VERIFIED", deepOnly: true },
  { name: "katana_web_crawl", what: "Follows same-origin links, up to 20 GETs, and skips links that look state-changing.", engine: "Katana, pinned image behind the egress filter", cat: "recon", level: "medium", status: "IMPLEMENTED" },
  { name: "security_header_scan", what: "Checks Strict-Transport-Security, X-Content-Type-Options and X-Frame-Options.", engine: "Own adapter", cat: "web", level: "low", status: "TESTED" },
  { name: "cookie_flag_scan", what: "Looks for cookies missing Secure, HttpOnly or SameSite.", engine: "Own adapter", cat: "web", level: "low", status: "TESTED" },
  { name: "cors_scan", what: "Sends one fixed Origin and reads how the server answers.", engine: "Own adapter", cat: "web", level: "low", status: "TESTED" },
  { name: "tls_certificate_scan", what: "One verifying TLS handshake: trust, expiry and name match. No HTTP request.", engine: "Own adapter", cat: "web", level: "low", status: "TESTED" },
  { name: "testssl_configuration_scan", what: "Protocols, ciphers and server preferences. Configuration checks only, no attack probes.", engine: "testssl.sh, pinned image", cat: "web", level: "medium", status: "IMPLEMENTED", deepOnly: true },
  { name: "zap_passive_scan", what: "Reads up to five pages from one origin and reports what ZAP's passive rules see.", engine: "OWASP ZAP, pinned image", cat: "web", level: "medium", status: "IMPLEMENTED" },
  { name: "hadolint", what: "Dockerfile checks: root user, untagged base image, sudo in RUN.", engine: "Hadolint, no network", cat: "source", status: "IMPLEMENTED" },
  { name: "checkov", what: "Twelve chosen Terraform and Kubernetes checks, such as a database reachable from outside.", engine: "Checkov 3.4.11, local image, no network", cat: "source", status: "IMPLEMENTED" },
  { name: "syft", what: "Lists the packages in a source copy or a local image, as an inventory.", engine: "Syft, no network", cat: "source", level: "passive", status: "IMPLEMENTED" },
  { name: "aws_checks", what: "S3 public-access block, security groups open to the world, root-account use. Read calls only.", engine: "boto3 against AWS APIs", cat: "cloud", level: "passive", status: "MOCKED" },
  { name: "cve_version_match", what: "Matches announced nginx, Apache and PHP versions to CVE ranges you import. Contacts nothing. Results are unconfirmed leads.", engine: "Offline NVD import", cat: "match", status: "TESTED" },
  { name: "validation_checks", what: "Six opt-in checks that repeat the original request to confirm or reject a finding. Never state-changing.", engine: "Same adapters, validation mode on", cat: "match", level: "low", status: "PARTIAL" },
  { name: "ml_advisory", what: "Estimates severity and exploit likelihood for a CVE. Advisory only, off by default.", engine: "scikit-learn models, checksum-pinned", cat: "match", status: "EXPERIMENTAL" },
];

const PLANNED = ["Nuclei", "Semgrep", "Trivy", "Playwright", "mitmproxy"];

const TABS: [Cat | "all", string][] = [
  ["all", "All"],
  ["recon", "Discover"],
  ["web", "Web checks"],
  ["source", "Source"],
  ["cloud", "Cloud"],
  ["match", "Match & confirm"],
];

// The engines named in TOOLS above, shown once each. Decorative: the cards below carry the same facts.
const ENGINES = ["Python standard library", "Nmap", "Katana", "OWASP ZAP", "testssl.sh", "Hadolint", "Checkov", "Syft", "boto3", "NVD import", "scikit-learn"];

const PIPE = ["Agent asks for a capability", "Tool Registry", "Scope Guard", "Sandbox", "Observation", "Finding with evidence"];
const MODES: [string, string, Level[]][] = [
  ["quick", "passive only", ["passive"]],
  ["standard", "adds low", ["passive", "low"]],
  ["deep", "adds medium", ["passive", "low", "medium"]],
];

export function ToolsSection() {
  const [tab, setTab] = useState<Cat | "all">("all");
  const shown = TOOLS.filter((t) => tab === "all" || t.cat === tab);
  const count = (c: Cat | "all") => TOOLS.filter((t) => c === "all" || t.cat === c).length;

  return (
    <section id="tools" className="lp-section" aria-labelledby="lp-tools">
      <div className="lp-wrap">
        <h2 id="lp-tools" className="lp-h2" data-reveal>
          The tools behind the findings
        </h2>
        <p className="lp-lead" data-reveal>
          Seventeen capabilities, each a small adapter with one job. Agents never run them directly: every call is checked against scope and the scan mode first.
        </p>

        <div className="lp-marquee" aria-hidden="true" data-reveal>
          {[0, 1].map((n) => (
            <div key={n} className="lp-marquee-track">
              {ENGINES.map((e) => (
                <span key={e}>{e}</span>
              ))}
            </div>
          ))}
        </div>

        <ol className="lp-pipe" aria-label="Every tool call follows this path" data-reveal>
          {PIPE.map((p, i) => (
            <li key={p}>
              <span className="lp-pipe-n" aria-hidden="true">{i + 1}</span>
              {p}
            </li>
          ))}
        </ol>

        <div className="lp-modes" data-reveal>
          <span className="lp-modes-h">How far each scan mode may reach</span>
          {MODES.map(([m, d, lv]) => (
            <div key={m} className="lp-mode">
              <b>{m}</b>
              <span>{d}</span>
              <i aria-hidden="true">
                {(["passive", "low", "medium"] as Level[]).map((l) => (
                  <em key={l} className={lv.includes(l) ? `on lvl-${l}` : ""} />
                ))}
              </i>
            </div>
          ))}
        </div>

        <div className="lp-seg" role="tablist" aria-label="Tool categories" data-reveal>
          {TABS.map(([id, label]) => (
            <button key={id} type="button" role="tab" aria-selected={tab === id} className={tab === id ? "on" : ""} onClick={() => setTab(id)}>
              {label} <span>{count(id)}</span>
            </button>
          ))}
        </div>

        <ul className="lp-tools" aria-live="polite">
          {shown.map((t) => (
            <li key={t.name} className="lp-tool">
              <div className="lp-tool-top">
                <code>{t.name}</code>
                {t.level && <span className={`lp-lvl lvl-${t.level}`}>{t.level}</span>}
              </div>
              <p>{t.what}</p>
              <div className="lp-tool-foot">
                <span className="lp-engine">{t.engine}</span>
                <span className="lp-tool-tags">
                  {t.deepOnly && <span className="lp-deep">deep only</span>}
                  <span className={`lp-st lp-st-${t.status.toLowerCase()}`}>{t.status}</span>
                </span>
              </div>
            </li>
          ))}
        </ul>

        <p className="lp-planned" data-reveal>
          <span>Planned, not integrated yet</span>
          {PLANNED.map((p) => (
            <b key={p}>{p}</b>
          ))}
        </p>
      </div>
    </section>
  );
}
