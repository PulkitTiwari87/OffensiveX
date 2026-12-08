import { useId, type ReactNode } from "react";

/** Sequential ramp, dark slate to teal to amber, tuned for the warm dark page. t is 0 to 1. */
const STOPS: [number, [number, number, number]][] = [
  [0, [29, 39, 51]],
  [0.3, [42, 95, 134]],
  [0.6, [79, 163, 143]],
  [0.85, [201, 196, 106]],
  [1, [240, 178, 75]],
];

export function ramp(t: number): string {
  const x = Math.min(1, Math.max(0, t));
  for (let i = 1; i < STOPS.length; i++) {
    const [t1, c1] = STOPS[i];
    const [t0, c0] = STOPS[i - 1];
    if (x <= t1) {
      const f = (x - t0) / (t1 - t0);
      const c = c0.map((v, k) => Math.round(v + (c1[k] - v) * f));
      return `rgb(${c[0]},${c[1]},${c[2]})`;
    }
  }
  const last = STOPS[STOPS.length - 1][1];
  return `rgb(${last[0]},${last[1]},${last[2]})`;
}

interface HeatmapProps {
  rows: string[];
  cols: string[];
  /** 0 to 1 colour intensity per cell. */
  intensity: number[][];
  /** Text printed in each cell; one or two lines separated by a newline. */
  cells: string[][];
  xTitle: string;
  yTitle: string;
  legend: [string, string];
  ariaLabel: string;
  cellW?: number;
  cellH?: number;
}

/** Coloured heat-map with printed values, so colour is never the only carrier of the number. */
export function Heatmap({ rows, cols, intensity, cells, xTitle, yTitle, legend, ariaLabel, cellW = 82, cellH = 54 }: HeatmapProps) {
  const gid = useId().replace(/:/g, "");
  const left = Math.max(78, Math.max(...rows.map((r) => r.length)) * 7 + 40), top = 8, bottom = 46;
  const w = left + cols.length * cellW + 14;
  const h = top + rows.length * cellH + bottom + 26;
  const lx = left, ly = top + rows.length * cellH + bottom;
  const lw = Math.min(200, cols.length * cellW);
  return (
    <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={ariaLabel} className="mlv-svg">
      <defs>
        <linearGradient id={`g${gid}`} x1="0" x2="1" y1="0" y2="0">
          {[0, 0.25, 0.5, 0.75, 1].map((s) => (
            <stop key={s} offset={`${s * 100}%`} stopColor={ramp(s)} />
          ))}
        </linearGradient>
      </defs>
      <text x={14} y={top + (rows.length * cellH) / 2} className="mlv-ax" textAnchor="middle" transform={`rotate(-90 14 ${top + (rows.length * cellH) / 2})`}>
        {yTitle}
      </text>
      {rows.map((r, i) => (
        <text key={r} x={left - 6} y={top + i * cellH + cellH / 2 + 4} textAnchor="end" className="mlv-t">
          {r}
        </text>
      ))}
      {cols.map((c, j) => (
        <text key={c} x={left + j * cellW + cellW / 2} y={top + rows.length * cellH + 16} textAnchor="middle" className="mlv-t">
          {c}
        </text>
      ))}
      <text x={left + (cols.length * cellW) / 2} y={top + rows.length * cellH + 34} textAnchor="middle" className="mlv-ax">
        {xTitle}
      </text>
      {rows.map((_, i) =>
        cols.map((_c, j) => {
          const t = intensity[i][j];
          const lines = cells[i][j].split("\n");
          const dark = t > 0.62;
          return (
            <g key={`${i}-${j}`}>
              <rect x={left + j * cellW + 1} y={top + i * cellH + 1} width={cellW - 2} height={cellH - 2} rx={2} fill={ramp(t)} />
              {lines.map((l, k) => (
                <text
                  key={k}
                  x={left + j * cellW + cellW / 2}
                  y={top + i * cellH + cellH / 2 + (lines.length > 1 ? (k === 0 ? -2 : 13) : 5)}
                  textAnchor="middle"
                  className={k === 0 ? "mlv-cell" : "mlv-cell2"}
                  fill={dark ? "#14110d" : "#f4ecdc"}
                >
                  {l}
                </text>
              ))}
            </g>
          );
        }),
      )}
      <rect x={lx} y={ly} width={lw} height={8} rx={2} fill={`url(#g${gid})`} />
      <text x={lx} y={ly + 21} className="mlv-t">{legend[0]}</text>
      <text x={lx + lw} y={ly + 21} textAnchor="end" className="mlv-t">{legend[1]}</text>
    </svg>
  );
}

export interface Series {
  name: string;
  points: [number, number][];
  /** CSS colour or var(). */
  color: string;
  dashed?: boolean;
  /** Dots on each point; defaults to on for short series only. */
  markers?: boolean;
}

interface LinePlotProps {
  series: Series[];
  xDomain: [number, number];
  yDomain: [number, number];
  xTicks: [number, string][];
  yTicks: [number, string][];
  xTitle: string;
  yTitle: string;
  ariaLabel: string;
}

/** Plain multi-series line plot; the legend is keyed by colour and dash, so colour is not the only cue. */
export function LinePlot({ series, xDomain, yDomain, xTicks, yTicks, xTitle, yTitle, ariaLabel }: LinePlotProps) {
  const W = 420, H = 280, l = 52, r = 14, t = 14, b = 46;
  const X = (v: number) => l + ((v - xDomain[0]) / (xDomain[1] - xDomain[0])) * (W - l - r);
  const Y = (v: number) => H - b - ((v - yDomain[0]) / (yDomain[1] - yDomain[0])) * (H - t - b);
  return (
    <svg viewBox={`0 0 ${W} ${H + 18 * 3}`} role="img" aria-label={ariaLabel} className="mlv-svg">
      {yTicks.map(([v, lab]) => (
        <g key={`y${v}`}>
          <line x1={l} x2={W - r} y1={Y(v)} y2={Y(v)} className="mlv-grid" />
          <text x={l - 6} y={Y(v) + 4} textAnchor="end" className="mlv-t">{lab}</text>
        </g>
      ))}
      {xTicks.map(([v, lab]) => (
        <g key={`x${v}`}>
          <line x1={X(v)} x2={X(v)} y1={t} y2={H - b} className="mlv-grid" />
          <text x={X(v)} y={H - b + 16} textAnchor="middle" className="mlv-t">{lab}</text>
        </g>
      ))}
      <line x1={l} x2={W - r} y1={H - b} y2={H - b} className="mlv-axis" />
      <line x1={l} x2={l} y1={t} y2={H - b} className="mlv-axis" />
      <text x={l + (W - l - r) / 2} y={H - b + 36} textAnchor="middle" className="mlv-ax">{xTitle}</text>
      <text x={12} y={t + (H - t - b) / 2} textAnchor="middle" className="mlv-ax" transform={`rotate(-90 12 ${t + (H - t - b) / 2})`}>{yTitle}</text>
      {series.map((s) => (
        <g key={s.name}>
          <polyline
            points={s.points.map(([x, y]) => `${X(x).toFixed(1)},${Y(y).toFixed(1)}`).join(" ")}
            fill="none"
            stroke={s.color}
            strokeWidth={2.4}
            strokeDasharray={s.dashed ? "6 4" : undefined}
            strokeLinejoin="round"
          />
          {(s.markers ?? (!s.dashed && s.points.length <= 14)) && s.points.map(([x, y]) => <circle key={`${x}-${y}`} cx={X(x)} cy={Y(y)} r={3.4} fill={s.color} />)}
        </g>
      ))}
      {series.map((s, i) => {
        const lx = l + (i % 2) * 190, ly = H + 6 + Math.floor(i / 2) * 18;
        return (
          <g key={`lg${s.name}`}>
            <line x1={lx} x2={lx + 22} y1={ly} y2={ly} stroke={s.color} strokeWidth={2.4} strokeDasharray={s.dashed ? "6 4" : undefined} />
            <text x={lx + 28} y={ly + 4} className="mlv-t">{s.name}</text>
          </g>
        );
      })}
    </svg>
  );
}

/** Every chart card has the same anatomy (title, fixed-ratio plot area, note) so the grid reads as one set. */
export function PlotCard({ title, note, children }: { title: string; note: ReactNode; children: ReactNode }) {
  return (
    <article className="mlp-card mlv-card">
      <h3>{title}</h3>
      <div className="mlv-plot">{children}</div>
      <p className="mlp-note">{note}</p>
    </article>
  );
}
