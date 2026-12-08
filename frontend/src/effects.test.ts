import { afterEach, describe, expect, it, vi } from "vitest";
import { initSpotlight } from "./effects";

describe("initSpotlight", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    document.body.innerHTML = "";
  });

  it("sets the pointer position on a card and on its card ancestors", () => {
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      cb(0);
      return 1;
    });
    document.body.innerHTML = `<section class="panel"><div class="stat"><span id="t">x</span></div></section>`;
    const stop = initSpotlight();
    const t = document.getElementById("t")!;
    t.dispatchEvent(new MouseEvent("pointermove", { bubbles: true, clientX: 30, clientY: 12 }));
    for (const sel of [".stat", ".panel"]) {
      const el = document.querySelector<HTMLElement>(sel)!;
      expect(el.style.getPropertyValue("--mx")).toBe("30px");
      expect(el.style.getPropertyValue("--my")).toBe("12px");
    }
    stop();
  });

  it("ignores pointers over non-card elements and stops after cleanup", () => {
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      cb(0);
      return 1;
    });
    document.body.innerHTML = `<p id="p">x</p><div class="stat" id="s"></div>`;
    const stop = initSpotlight();
    document.getElementById("p")!.dispatchEvent(new MouseEvent("pointermove", { bubbles: true, clientX: 5, clientY: 5 }));
    expect(document.getElementById("s")!.style.getPropertyValue("--mx")).toBe("");
    stop();
    document.getElementById("s")!.dispatchEvent(new MouseEvent("pointermove", { bubbles: true, clientX: 9, clientY: 9 }));
    expect(document.getElementById("s")!.style.getPropertyValue("--mx")).toBe("");
  });
});
