import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import cytoscape from "cytoscape";
import { App } from "./App";
import type { AttackHop, AttackPath } from "./api";
import { graphElements, graphStyle } from "./AttackGraph";
import { AuthProvider } from "./auth";

// jsdom has no canvas: the library is stubbed and we assert on what it is given.
const destroy = vi.fn();
vi.mock("cytoscape", () => ({ default: vi.fn(() => ({ destroy, style: vi.fn() })) }));

/** Synthetic nodes, hop and path. */
const node = (node_id: string, access_level: string, asset = "http://localhost:1/") => ({
  node_id,
  asset,
  access_level,
});
const ENTRY = node("aaaaaaaa-0000", "unauthenticated_access");
const MIDDLE = node("bbbbbbbb-0000", "code_execution");
const END = node("cccccccc-0000", "data_access", "http://localhost:2");
const hop = (over: Partial<AttackHop> = {}): AttackHop => ({
  edge_id: "edge-1",
  source: ENTRY,
  destination: MIDDLE,
  relationship: "exploits",
  evidence_level: "potential",
  rule_id: "synthetic-rule-v1",
  finding_id: "f1",
  ...over,
});
const path = (over: Partial<AttackPath>): AttackPath => {
  const hops = over.hops ?? [hop({ evidence_level: over.evidence_level ?? "potential" })];
  return {
    id: "p1",
    entry_node_id: ENTRY.node_id,
    target_node_id: MIDDLE.node_id,
    edge_ids: hops.map((h) => h.edge_id),
    path_risk: null,
    evidence_level: "potential",
    rules_version: "v2",
    ...over,
    hops,
  };
};
const SECOND = hop({
  edge_id: "edge-2",
  source: MIDDLE,
  destination: END,
  evidence_level: "verified",
});
const twoHops = path({
  id: "p2",
  target_node_id: END.node_id,
  hops: [hop(), SECOND],
});

const json = (body: unknown) =>
  new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });

async function openPathsTab(paths: AttackPath[]) {
  const routes: Record<string, unknown> = {
    "/auth/me": {
      user: { id: "u1", username: "alice", role: "viewer" },
      csrf_token: "c",
      expires_at: "2099-01-01T00:00:00Z",
    },
    "/system/status": { environment: "development", llm: { enabled: false, provider: null, model: null } },
    "/assessments/a1": {
      id: "a1",
      target_id: "t1",
      authorization_id: "au1",
      scan_mode: "standard",
      validation_enabled: false,
      status: "completed",
      started_at: null,
      finished_at: null,
      agent_runs: [],
    },
    "/findings?assessment_id=a1": [],
    "/assessments/a1/assets": [],
    "/assessments/a1/attack-paths": paths,
    "/assessments/a1/events": [],
    "/assessments/a1/reports": [],
  };
  vi.stubGlobal("fetch", vi.fn(async (url: string) => json(routes[url.replace("/api/v1", "")])));
  const view = render(
    <MemoryRouter initialEntries={["/assessments/a1"]}>
      <AuthProvider>
        <App />
      </AuthProvider>
    </MemoryRouter>,
  );
  const user = userEvent.setup();
  await user.click(await screen.findByRole("tab", { name: /Attack paths/ }));
  return { ...view, user, panel: screen.getByRole("tabpanel", { name: /Attack paths/ }) };
}

const lineOf = (level: string) => {
  const rules = graphStyle(document.body) as { selector: string; style: Record<string, unknown> }[];
  const { style } = rules.find((r) => r.selector === `edge[level = "${level}"]`)!;
  return `${String(style["line-style"])}/${String(style.width)}`;
};

beforeEach(() => vi.clearAllMocks());

describe("attack graph elements", () => {
  it("labels every evidence level in text and gives each its own line style", () => {
    const levels = ["verified", "observed", "inferred", "potential"];
    const { edges } = graphElements(
      levels.map((l) => path({ id: l, hops: [hop({ edge_id: l, evidence_level: l })] })),
    );
    const labels = Object.fromEntries(edges.map((e) => [e.level, e.label]));
    expect(labels).toEqual({
      verified: "verified",
      observed: "observed",
      inferred: "inferred · unconfirmed",
      potential: "potential · unconfirmed",
    });
    expect(new Set(levels.map(lineOf)).size).toBe(4);
    expect(lineOf("verified")).toMatch(/^solid/);
    expect(lineOf("observed")).toMatch(/^solid/);
    expect(lineOf("inferred")).toMatch(/^dashed/);
    expect(lineOf("potential")).toMatch(/^dotted/);
  });

  it("never draws an unrecognised level as confirmed", () => {
    for (const level of ["confirmed", "constructor", ""]) {
      const [edge] = graphElements([path({ evidence_level: level })]).edges;
      expect(edge.level).toBe("unknown");
      expect(edge.label).toContain("unconfirmed");
    }
    expect(lineOf("unknown")).toMatch(/^dotted/);
  });

  it("draws every real hop once, with its own level, and names nodes by access level and asset", () => {
    const { nodes, edges } = graphElements([path({}), twoHops]);
    const label = Object.fromEntries(nodes.map((n) => [n.id, n.label]));
    expect(edges.map((e) => [label[e.source], label[e.target], e.label]).sort()).toEqual([
      ["code_execution · http://localhost:1/", "data_access · http://localhost:2", "verified"],
      ["unauthenticated_access · http://localhost:1/", "code_execution · http://localhost:1/", "potential · unconfirmed"],
    ]);
    expect(nodes).toHaveLength(3);
  });

  it("is unchanged when the server returns the same paths in another order with new path ids", () => {
    const a = path({});
    expect(graphElements([{ ...twoHops, id: "x" }, { ...a, id: "y" }])).toEqual(graphElements([a, twoHops]));
  });
});

describe("attack paths tab", () => {
  it("shows the honest empty state and never loads the graph", async () => {
    const { panel } = await openPathsTab([]);
    expect(await within(panel).findByText("No attack paths were derived.")).toBeInTheDocument();
    expect(panel).toHaveTextContent("does not mean the target is safe");
    expect(panel).toHaveTextContent("No path is proof of exploitation");
    expect(within(panel).queryByRole("img")).not.toBeInTheDocument();
    expect(cytoscape).not.toHaveBeenCalled();
  });

  it("draws the graph with a legend and keeps the table", async () => {
    const { panel, user } = await openPathsTab([path({})]);
    expect(await within(panel).findByRole("img", { name: /Attack graph: 2 nodes, 1 edge/ })).toBeInTheDocument();
    await waitFor(() => expect(cytoscape).toHaveBeenCalledTimes(1));
    const options = vi.mocked(cytoscape).mock.calls[0][0] as unknown as {
      elements: { data: { label: string } }[];
      layout: { animate: boolean };
    };
    expect(options.elements.map((e) => e.data.label)).toContain("potential · unconfirmed");
    expect(options.layout.animate).toBe(false);

    const legend = within(panel).getByRole("list", { name: "Evidence levels" });
    for (const text of ["verified", "observed", "inferred", "potential", "solid", "dashed", "dotted", "unconfirmed"]) {
      expect(legend).toHaveTextContent(text);
    }
    expect(panel).toHaveTextContent(
      "No path is proof of exploitation, and an empty graph does not mean the target is safe.",
    );

    const table = within(panel).getByRole("table");
    expect(table).toHaveTextContent("potential");
    expect(table).toHaveTextContent("unauthenticated_access · http://localhost:1/");
    expect(table).toHaveTextContent("code_execution · http://localhost:1/");

    // Leaving the tab releases the canvas.
    await user.click(screen.getByRole("tab", { name: /Assets/ }));
    expect(destroy).toHaveBeenCalledTimes(1);
  });

  it("keeps hostile labels inert", async () => {
    const hostile = "<img src=x onerror=alert(1)>";
    const bad = node(hostile, hostile, "<script>x");
    const { container, panel } = await openPathsTab([
      path({
        entry_node_id: hostile,
        evidence_level: hostile,
        rules_version: hostile,
        hops: [hop({ source: bad, evidence_level: hostile, rule_id: hostile, relationship: hostile })],
      }),
    ]);
    await waitFor(() => expect(cytoscape).toHaveBeenCalled());
    expect(container.querySelector("img, script, [onerror]")).toBeNull();
    expect(within(panel).getByRole("table")).toHaveTextContent(`${hostile} · <script>x`);
  });

  it("says when a path has a step the server could not resolve", async () => {
    const { panel } = await openPathsTab([{ ...twoHops, hops: [hop()] }]);
    expect(await within(panel).findByText(/1 step could not be resolved and is not drawn/)).toBeInTheDocument();
    const table = within(panel).getByRole("table");
    expect(table).toHaveTextContent("node · cccccccc");
  });

  it("says so, and keeps the table, when the graph cannot be drawn", async () => {
    vi.mocked(cytoscape).mockImplementationOnce(() => {
      throw new Error("no canvas");
    });
    const { panel } = await openPathsTab([path({})]);
    expect(await within(panel).findByText(/The graph could not be drawn/)).toBeInTheDocument();
    expect(within(panel).getByRole("table")).toBeInTheDocument();
  });
});
