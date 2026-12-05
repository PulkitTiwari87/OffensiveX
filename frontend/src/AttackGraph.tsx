import type { Core, ElementDefinition, LayoutOptions, StylesheetJson } from "cytoscape";
import { useEffect, useRef, useState } from "react";
import type { AttackHop, AttackPath } from "./api";
import { Notice } from "./ui";

const NOT_PROOF = "No path is proof of exploitation, and an empty graph does not mean the target is safe.";

/** Line style carries the level alongside the edge text; colour carries nothing. */
const LEVELS = {
  verified: { line: "solid", width: 5, text: "verified", legend: "thick solid line: the step was confirmed" },
  observed: { line: "solid", width: 2, text: "observed", legend: "thin solid line: the underlying fact was seen" },
  inferred: {
    line: "dashed",
    width: 2,
    text: "inferred · unconfirmed",
    legend: "dashed line: unconfirmed, derived by a rule",
  },
  potential: {
    line: "dotted",
    width: 2,
    text: "potential · unconfirmed",
    legend: "dotted line: unconfirmed, rests on an unverified finding",
  },
} as const;
const UNKNOWN = { line: "dotted", width: 2, text: "unrecognised level · unconfirmed" } as const;

type Level = keyof typeof LEVELS | "unknown";

const levelOf = (value: string): Level =>
  Object.prototype.hasOwnProperty.call(LEVELS, value) ? (value as keyof typeof LEVELS) : "unknown";

/** A node is named by its access level and asset; by id only if no hop carries it. */
export function nodeLabel(paths: AttackPath[], nodeId: string): string {
  const node = paths
    .flatMap((p) => p.hops)
    .flatMap((h) => [h.source, h.destination])
    .find((n) => n.node_id === nodeId);
  return node ? `${node.access_level} · ${node.asset}` : `node · ${nodeId.slice(0, 8)}`;
}

/**
 * One edge per real hop, shared hops drawn once. Element ids are our own, and the
 * order is stable across refreshes (the server re-creates path rows).
 */
export function graphElements(paths: AttackPath[]) {
  const key = (h: AttackHop) =>
    JSON.stringify([h.source.node_id, h.destination.node_id, h.evidence_level, h.relationship, h.rule_id, h.finding_id]);
  const unique = new Map(paths.flatMap((p) => p.hops).map((h) => [h.edge_id, h]));
  const sorted = [...unique.values()].sort((a, b) => key(a).localeCompare(key(b)));
  const ids = new Map<string, string>();
  const nodes: { id: string; label: string }[] = [];
  const nodeId = (raw: string) => {
    let id = ids.get(raw);
    if (id === undefined) {
      id = `n${nodes.length}`;
      ids.set(raw, id);
      nodes.push({ id, label: nodeLabel(paths, raw) });
    }
    return id;
  };
  const edges = sorted.map((h, i) => {
    const level = levelOf(h.evidence_level);
    return {
      id: `e${i}`,
      source: nodeId(h.source.node_id),
      target: nodeId(h.destination.node_id),
      level,
      label: level === "unknown" ? UNKNOWN.text : LEVELS[level].text,
    };
  });
  return { nodes, edges };
}

/** Cytoscape draws on a canvas and cannot read CSS variables, so resolve the theme tokens here. */
export function graphStyle(element: Element): StylesheetJson {
  const css = getComputedStyle(element);
  const token = (name: string, fallback: string) => css.getPropertyValue(name).trim() || fallback;
  const text = token("--text", "#e8ecf0");
  const line = token("--text-2", "#a9b3be");
  const surface = token("--panel", "#14181d");
  return [
    {
      selector: "node",
      style: {
        label: "data(label)",
        color: text,
        "font-size": 11,
        "text-valign": "bottom",
        "text-margin-y": 6,
        "text-wrap": "wrap",
        "text-max-width": "160px",
        "text-overflow-wrap": "anywhere",
        "background-color": surface,
        "border-width": 2,
        "border-color": line,
      },
    },
    {
      selector: "edge",
      style: {
        label: "data(label)",
        color: text,
        "font-size": 10,
        "text-background-color": surface,
        "text-background-opacity": 1,
        "text-background-padding": "2px",
        "curve-style": "bezier",
        "control-point-step-size": 60,
        "target-arrow-shape": "triangle",
        "target-arrow-color": line,
        "line-color": line,
      },
    },
    ...(["verified", "observed", "inferred", "potential", "unknown"] as const).map((level) => {
      const spec = level === "unknown" ? UNKNOWN : LEVELS[level];
      return { selector: `edge[level = "${level}"]`, style: { "line-style": spec.line, width: spec.width } };
    }),
  ];
}

function Legend() {
  return (
    <ul className="graph-legend small" aria-label="Evidence levels">
      {Object.values(LEVELS).map((spec) => (
        <li key={spec.text}>
          <svg width="36" height="8" aria-hidden="true" focusable="false">
            <line
              x1="0"
              y1="4"
              x2="36"
              y2="4"
              stroke="currentColor"
              strokeWidth={spec.width}
              strokeDasharray={spec.line === "dashed" ? "8 4" : spec.line === "dotted" ? "2 4" : undefined}
            />
          </svg>
          <span>
            <strong>{spec.text.split(" ")[0]}</strong> — {spec.legend}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function AttackGraph({ paths }: { paths: AttackPath[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const [failed, setFailed] = useState(false);
  const graph = graphElements(paths);
  const missing = paths.reduce((n, p) => n + Math.max(0, p.edge_ids.length - p.hops.length), 0);
  // Rebuild only when the drawing would change, not on every poll of a running assessment.
  const signature = JSON.stringify(graph);

  useEffect(() => {
    let cy: Core | undefined;
    let gone = false;
    const scheme = window.matchMedia?.("(prefers-color-scheme: light)");
    const restyle = () => {
      if (cy && ref.current) cy.style(graphStyle(ref.current));
    };
    const { nodes, edges } = JSON.parse(signature) as ReturnType<typeof graphElements>;
    const elements: ElementDefinition[] = [...nodes, ...edges].map((data) => ({ data }));
    setFailed(false);
    // Loaded on demand so that other pages do not download the library.
    import("cytoscape")
      .then(({ default: cytoscape }) => {
        if (gone || !ref.current) return;
        cy = cytoscape({
          container: ref.current,
          elements,
          style: graphStyle(ref.current),
          // No animation at all, which also satisfies reduced motion. Left to right, so
          // that node labels (drawn below) never sit on an edge or its label.
          layout: {
            name: "breadthfirst",
            directed: true,
            direction: "rightward",
            animate: false,
            padding: 24,
            spacingFactor: 1.75,
          } as LayoutOptions,
          maxZoom: 1.25,
          userZoomingEnabled: false, // the wheel keeps scrolling the page
          autoungrabify: true,
          boxSelectionEnabled: false,
        });
      })
      .catch(() => {
        if (!gone) setFailed(true);
      });
    scheme?.addEventListener("change", restyle);
    return () => {
      gone = true;
      scheme?.removeEventListener("change", restyle);
      cy?.destroy();
    };
  }, [signature]);

  const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;
  return (
    <div className="panel-body">
      {failed && <Notice kind="warn">The graph could not be drawn. The table below lists every path.</Notice>}
      {missing > 0 && (
        <Notice kind="warn">
          {missing === 1 ? "1 step could not be resolved and is" : `${missing} steps could not be resolved and are`} not
          drawn.
        </Notice>
      )}
      <div
        ref={ref}
        className="graph-canvas"
        hidden={failed}
        role="img"
        aria-label={`Attack graph: ${count(graph.nodes.length, "node")}, ${count(graph.edges.length, "edge")}. The table below lists the same paths.`}
      />
      <Legend />
      <p className="muted small">
        Each edge is one step of a path, with that step's own evidence level; a step shared by several paths is drawn
        once. {NOT_PROOF}
      </p>
    </div>
  );
}
