// @vitest-environment jsdom
// The popup on a page whose login has a one-time code, with the presence
// gate on and no window open for this browser (after a cold start, or
// after unlocking from the Mac app): opening it asks klavd only `quiet`,
// so no Touch ID dialog opens, and shows «Show code»; the click is what
// goes through the gate (ADR 0041, decision A as amended on 2026-12-08).
import { describe, expect, it, vi } from "vitest";
import type { Request } from "../src/shared/protocol";

vi.mock("../src/shared/wasm", () => ({ klavCore: () => Promise.reject(new Error("no wasm in tests")) }));

/** Every request the popup sent klavd, in order. */
const sent: Request[] = [];
/** Whether the browser's window is open: a code passes `quiet` only then. */
let windowOpen = false;

const status = {
  version: "0.0.0",
  protocol: 1,
  pid: 1,
  logged_in: true,
  unlocked: true,
  idle_lock_secs: 900,
  touch_id: { available: true, enrolled: true },
  revision: 1,
  presence: { key: "parent" },
  quiet_supported: true,
};

function answer(request: Request): { ok: true; value: unknown } | { ok: false; error: { code: string; message: string } } {
  switch (request.op) {
    case "status":
      return { ok: true, value: status };
    case "suggest":
      return {
        ok: true,
        value: { host: "github.com", logins: [{ id: "i-gh", kind: "login", title: "GitHub", username: "ana", location: "Personal", totp: true }] },
      };
    case "totp":
      if (request.quiet === true && !windowOpen) return { ok: false, error: { code: "presence_required", message: "no presence window covers this value" } };
      // A click: Touch ID in klavd, which opens the browser's window.
      windowOpen = true;
      return { ok: true, value: { code: "123456", remaining: 25 } };
    case "list":
    case "approvals":
    case "tasks":
    case "secret_requests":
    case "environments":
      return { ok: true, value: [] };
    default:
      return { ok: true, value: null };
  }
}

const chrome = (globalThis as unknown as { chrome: Record<string, unknown> }).chrome;
Object.assign(chrome, {
  runtime: {
    id: "klav",
    getURL: (path: string) => `chrome-extension://klav/${path}`,
    sendMessage: (message: { type: string; request?: Request }) => {
      if (message.type === "popup_here") return Promise.resolve({ ok: true, value: { url: "https://github.com/login" } });
      if (message.type === "daemon" && message.request) {
        sent.push(message.request);
        return Promise.resolve(answer(message.request));
      }
      return Promise.resolve({ ok: true, value: null });
    },
  },
  storage: { local: { get: () => Promise.resolve({}), set: () => Promise.resolve() }, onChanged: { addListener: () => undefined } },
});
Object.assign(globalThis, {
  ResizeObserver: class {
    observe(): void {}
    disconnect(): void {}
  },
  IntersectionObserver: class {
    observe(): void {}
    unobserve(): void {}
    disconnect(): void {}
  },
  fetch: () => Promise.reject(new Error("no network in tests")),
});

const totps = (): Request[] => sent.filter((r) => r.op === "totp");

describe("the popup's codes with no presence window open", () => {
  it("asks only quietly on open, shows «Show code», and the click goes through the gate", async () => {
    const app = document.createElement("div");
    app.id = "app";
    document.body.append(app);
    await import("../src/ui/popup");
    const reveal = await vi.waitFor(() => {
      const button = document.querySelector<HTMLButtonElement>(".row-here .code-reveal");
      if (!button) throw new Error("no «Show code» yet");
      return button;
    });
    expect(reveal.textContent).toBe("Show code");
    expect(reveal.getAttribute("aria-label")).toBe("Show the code for GitHub");
    // Opening it never asked through the gate: every code request was quiet.
    expect(totps().length).toBeGreaterThan(0);
    expect(totps().every((r) => r.op === "totp" && r.quiet === true)).toBe(true);
    // The group's text is «Show code» alone: no digits next to it.
    expect(document.querySelector(".row-here .code-s")).toBeNull();
    expect(document.querySelector(".row-here .live")?.textContent).toBe("Show code");

    reveal.click();
    await vi.waitFor(() => {
      expect(document.querySelector(".row-here .code-s")?.textContent).toBe("123 456");
    });
    const asked = totps().filter((r) => r.op === "totp" && r.quiet !== true);
    expect(asked).toEqual([{ op: "totp", query: "i-gh" }]);
    expect(reveal.isConnected).toBe(false);
    expect(document.querySelector(".row-here .live")?.textContent).toBe("123 456");
  });
});
