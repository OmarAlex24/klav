// @vitest-environment jsdom
// The popup's «All» list with the presence gate on and no window open for
// this browser: a login without a one-time code gets `not_found` from its
// quiet `totp` (klavd checks the field before anything else, as `view`
// without `reveal` shows it) and shows its kind, not a code waiting for a
// click; a login with one waits for a click. Nothing asks through the gate
// (the review of 2026-12-09, D1).
import { describe, expect, it, vi } from "vitest";
import type { Request } from "../src/shared/protocol";

vi.mock("../src/shared/wasm", () => ({ klavCore: () => Promise.reject(new Error("no wasm in tests")) }));

/** Every request the popup sent klavd, in order. */
const sent: Request[] = [];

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

const summary = (id: string, title: string): Record<string, unknown> => ({
  id,
  reference: `klav://Personal/General/${title}`,
  vault_id: "v",
  vault: "Personal",
  project_id: "p",
  project: "General",
  kind: "login",
  title,
  username: "ana",
  urls: [],
  tags: [],
  version: 1,
  updated_at: 0,
  trashed: false,
});

/** What the fixed klavd answers a quiet `totp` with no window open. */
function totp(request: Extract<Request, { op: "totp" }>): { ok: false; error: { code: string; message: string } } {
  if (request.query === "i-mail") return { ok: false, error: { code: "not_found", message: "a one-time password field" } };
  return { ok: false, error: { code: "presence_required", message: "no presence window covers this value" } };
}

function answer(request: Request): { ok: true; value: unknown } | { ok: false; error: { code: string; message: string } } {
  switch (request.op) {
    case "status":
      return { ok: true, value: status };
    case "list":
      return { ok: true, value: [summary("i-gh", "GitHub"), summary("i-mail", "Mail")] };
    case "suggest":
      return { ok: true, value: { logins: [] } };
    case "totp":
      return totp(request);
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
      if (message.type === "popup_here") return Promise.resolve({ ok: true, value: null });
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
  // Every row is on screen.
  IntersectionObserver: class {
    constructor(private readonly callback: (entries: { target: Element; isIntersecting: boolean }[]) => void) {}
    observe(target: Element): void {
      queueMicrotask(() => {
        this.callback([{ target, isIntersecting: true }]);
      });
    }
    unobserve(): void {}
    disconnect(): void {}
  },
  fetch: () => Promise.reject(new Error("no network in tests")),
});
// The type tabs scroll the chosen one into view; jsdom has no layout.
Element.prototype.scrollIntoView = (): void => undefined;

const row = (title: string): Element | undefined =>
  [...document.querySelectorAll(".row")].find((r) => r.querySelector(".row-title")?.textContent === title);

describe("the «All» list with no presence window open", () => {
  it("shows a login without a code by its kind, keeps one with a code waiting, and asks nothing through the gate", async () => {
    const app = document.createElement("div");
    app.id = "app";
    document.body.append(app);
    await import("../src/ui/popup");
    await vi.waitFor(() => {
      expect(row("Mail")?.querySelector(".row-totp")).toBeNull();
      expect(row("Mail")?.querySelector(".row-end .mono")?.textContent).toBe("login");
    });
    const gh = row("GitHub")?.querySelector(".row-totp");
    expect(gh?.getAttribute("aria-label")).toBe("Copy code for GitHub");
    expect(gh?.querySelector(".code-s")?.textContent).toBe("··· ···");
    const totps = sent.filter((r): r is Extract<Request, { op: "totp" }> => r.op === "totp");
    expect(totps.map((r) => r.query).sort()).toEqual(["i-gh", "i-mail"]);
    expect(totps.every((r) => r.quiet === true)).toBe(true);
  });
});
