// Generates both cuts from one source: project/ (16:9) and project-916/ (9:16, re-laid out, not cropped).
import { readFileSync, writeFileSync, mkdirSync, copyFileSync, existsSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "src", "trailer.src.html"), "utf8");
const targets = [
  { dir: "project", fmt: "wide", w: 1920, h: 1080 },
  { dir: "project-916", fmt: "tall", w: 1080, h: 1920 },
];
for (const t of targets) {
  const out = join(here, t.dir);
  mkdirSync(out, { recursive: true });
  const html = src.replaceAll("__W__", t.w).replaceAll("__H__", t.h).replaceAll("__FMT__", t.fmt);
  writeFileSync(join(out, "index.html"), html);
  for (const f of ["gsap.min.js", "hyperframes.json", "package.json"]) {
    const from = join(here, "project", f);
    if (t.dir !== "project" && existsSync(from)) copyFileSync(from, join(out, f));
  }
  if (t.dir !== "project") writeFileSync(join(out, "meta.json"), JSON.stringify({ id: "offensivex-trailer-916", name: "OffensiveX trailer 9:16" }, null, 2));
  mkdirSync(join(out, "fonts"), { recursive: true });
  for (const f of readdirSync(join(here, "fonts"))) copyFileSync(join(here, "fonts", f), join(out, "fonts", f));
  console.log("wrote", join(t.dir, "index.html"));
}
