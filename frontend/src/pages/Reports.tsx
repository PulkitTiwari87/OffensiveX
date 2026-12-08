import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import { Async, EmptyState, Notice, PageHeader, Panel, Tabs, download, fmtDate, useAsync } from "../ui";
import { ReportSummary } from "./ReportSummary";

type View = "summary" | "markdown" | "json";

export function ReportPage() {
  const { id = "" } = useParams();
  const report = useAsync(() => api.report(id), [id]);
  const [tab, setTab] = useState<View>("summary");

  return (
    <Async state={report}>
      {(r) => {
        const json = r.content_json ? JSON.stringify(r.content_json, null, 2) : null;
        const markdown = r.content_markdown;
        const aiSummary = (r.provenance as { ai_summary?: { status?: string } }).ai_summary;
        const view: View = tab === "summary" && !r.content_json ? "markdown" : tab;
        const shown = view === "markdown" ? markdown : json;
        return (
          <>
            <PageHeader
              title="Report"
              sub={
                <>
                  Generated {fmtDate(r.generated_at)} · formats: {r.formats.join(", ")}
                </>
              }
              actions={
                <>
                  {markdown && (
                    <button className="secondary" onClick={() => download(`report-${r.id}.md`, markdown, "text/markdown")}>
                      Download .md
                    </button>
                  )}
                  {json && (
                    <button className="secondary" onClick={() => download(`report-${r.id}.json`, json, "application/json")}>
                      Download .json
                    </button>
                  )}
                  <a className="btn secondary" href={`/api/v1/reports/${r.id}/pdf`} download>
                    Download PDF
                  </a>
                  <Link className="btn secondary" to={`/assessments/${r.assessment_id}`}>
                    Open assessment
                  </Link>
                </>
              }
            />
            {aiSummary?.status && aiSummary.status !== "generated" && (
              <Notice kind="info">AI executive summary: {aiSummary.status}. The findings below are unaffected.</Notice>
            )}
            <div className="panel">
              <Tabs
                label="Report format"
                value={view}
                onChange={setTab}
                tabs={[
                  ...(r.content_json ? [{ id: "summary" as const, label: "Summary" }] : []),
                  { id: "markdown", label: "Markdown" },
                  { id: "json", label: "JSON" },
                ]}
              />
              <div role="tabpanel" id={`panel-${view}`} aria-labelledby={`tab-${view}`}>
                {view === "summary" && r.content_json ? (
                  <ReportSummary data={r.content_json} />
                ) : shown ? (
                  // Report text includes strings captured from targets; show it as plain text.
                  <pre className="report">{shown}</pre>
                ) : (
                  <EmptyState title={`This report was not generated in the ${view} format.`} />
                )}
              </div>
            </div>
            <Panel title="Provenance">
              <details>
                <summary className="muted small" style={{ cursor: "pointer" }}>
                  How this report was produced
                </summary>
                <pre>{JSON.stringify(r.provenance, null, 2)}</pre>
              </details>
            </Panel>
          </>
        );
      }}
    </Async>
  );
}
