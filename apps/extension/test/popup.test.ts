// @vitest-environment jsdom
// The popup (`ui/popup.ts`): klavd's idle lock (T31) and the «Related
// sites» group (ADR 0025 §5). Trusted input tells the background
// (`activity`); «Fill» of a related site asks for the fill as a pick
// (`parent`), so klavd fills it only with `chosen`.
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { REPORT_MS } from "../src/shared/activity";
import type { PageMessage } from "../src/shared/messages";
import type { Request, Suggestion, Suggestions } from "../src/shared/protocol";

vi.mock("../src/shared/wasm", () => ({ klavCore: () => Promise.reject(new Error("no wasm in tests")) }));

let suggestions: Suggestions | undefined;
const sent: PageMessage[] = [];
const unlocked = { logged_in: true, unlocked: true, revision: 1, touch_id: { available: false, enrolled: false } };

/** What klavd answers through the background, enough for the vault screen. */
function daemon(request: Request): unknown {
  switch (request.op) {
    case "status":
      return unlocked;
    case "suggest":
      return suggestions;
    case "list":
    case "environments":
      return [];
    default:
      return null;
  }
}

const chrome = (globalThis as unknown as { chrome: Record<string, unknown> }).chrome;
Object.assign(chrome, {
  runtime: {
    id: "klav",
    getURL: (path: string) => `chrome-extension://klav/${path}`,
    sendMessage: (message: PageMessage) => {
      sent.push(message);
      if (message.type === "daemon") return Promise.resolve({ ok: true, value: daemon(message.request) });
      if (message.type === "popup_here") return Promise.resolve({ ok: true, value: { url: "https://mail.google.com/mail/u/0/" } });
      if (message.type === "popup_fill") return Promise.resolve({ ok: true, value: { filled: 1 } });
      return Promise.resolve({ ok: true, value: null });
    },
    onMessage: { addListener: () => undefined, removeListener: () => undefined },
    connect: () => ({ onMessage: { addListener: () => undefined }, onDisconnect: { addListener: () => undefined }, postMessage: () => undefined, disconnect: () => undefined }),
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
window.close = () => undefined;

/** The popup's activity listeners, by event type, with their options. */
const listeners = new Map<string, { listener: EventListener; options: unknown }>();
let now = 1_000_000;

beforeAll(async () => {
  vi.spyOn(Date, "now").mockImplementation(() => now);
  const add = document.addEventListener.bind(document) as (type: string, listener: EventListenerOrEventListenerObject, options?: boolean | AddEventListenerOptions) => void;
  vi.spyOn(document, "addEventListener").mockImplementation((type: string, listener: EventListenerOrEventListenerObject, options?: boolean | AddEventListenerOptions) => {
    if (typeof listener === "function" && typeof options === "object" && options.capture === true) listeners.set(type, { listener, options });
    add(type, listener, options);
  });
  suggestions = { host: "mail.google.com", logins: [], cards: [], identities: [] };
  document.body.replaceChildren(Object.assign(document.createElement("main"), { id: "app" }));
  await import("../src/ui/popup");
  await vi.waitFor(() => {
    expect(document.querySelector(".screen-vault")).not.toBeNull();
  });
});

const activities = (): number => sent.filter((m) => m.type === "activity").length;

describe("the popup and klavd's idle lock (T31)", () => {
  it("listens for a key, a click, typing and the wheel, not for scroll", () => {
    for (const type of ["pointerdown", "keydown", "input", "wheel"]) {
      expect(listeners.get(type)?.options, type).toEqual({ capture: true, passive: true });
    }
    expect(listeners.has("scroll")).toBe(false);
  });

  it("tells the background about trusted input only, at most once every few seconds", () => {
    sent.length = 0;
    // What the popup's own code (or anything but the person) makes.
    document.body.dispatchEvent(new MouseEvent("pointerdown", { bubbles: true }));
    document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "a", bubbles: true }));
    document.body.dispatchEvent(new Event("input", { bubbles: true }));
    document.body.dispatchEvent(new WheelEvent("wheel", { bubbles: true }));
    expect(activities()).toBe(0);

    // The browser's own events (jsdom can't make them, so the listener gets one as the browser would hand it).
    const trusted = (type: string): void => {
      listeners.get(type)?.listener({ isTrusted: true, type } as unknown as Event);
    };
    for (const type of ["pointerdown", "keydown", "input", "wheel"]) trusted(type);
    expect(activities()).toBe(1);
    now += REPORT_MS - 1;
    trusted("keydown");
    expect(activities()).toBe(1);
    now += 1;
    trusted("wheel");
    expect(activities()).toBe(2);
  });
});

const login = (id: string, title: string, extra: Partial<Suggestion> = {}): Suggestion => ({ id, kind: "login", title, location: "Personal/General", ...extra });

/** Opens the popup with these suggestions for the active tab; the «On this page» section once drawn. */
async function popup(over: Partial<Suggestions>): Promise<HTMLElement> {
  suggestions = { host: "mail.google.com", logins: [], cards: [], identities: [], ...over };
  const app = document.createElement("main");
  app.id = "app";
  document.body.replaceChildren(app);
  vi.resetModules();
  await import("../src/ui/popup");
  await vi.waitFor(() => {
    expect(document.querySelector(".screen-vault section.group h2.label")).not.toBeNull();
  });
  return document.querySelector(".screen-vault section.group") as HTMLElement;
}

const labels = (here: HTMLElement): string[] => [...here.querySelectorAll("h2.label")].map((l) => l.textContent);
const rows = (here: HTMLElement): { title: string | null; sub: string | null }[] =>
  [...here.querySelectorAll(".row")].map((r) => ({ title: r.querySelector(".row-title")?.textContent ?? null, sub: r.querySelector(".row-sub")?.textContent ?? null }));

beforeEach(() => {
  suggestions = undefined;
  sent.length = 0;
});

describe("the popup's «Related sites» group (ADR 0025 §5)", () => {
  const google = login("g1", "Google", { username: "ana@example.com", relation: "related", site: "accounts.google.com" });

  it("comes after the page's logins and the subdomain group, with the saved host first", async () => {
    const here = await popup({
      logins: [login("l1", "Gmail (work)", { username: "work@example.com", relation: "exact" })],
      parent: [login("p1", "Inbox", { username: "ana", relation: "parent", site: "x.mail.google.com" })],
      related: [google],
    });
    await vi.waitFor(() => {
      expect(labels(here)).toEqual(["On mail.google.com", "Saved for a subdomain", "Related sites"]);
    });
    expect(rows(here)).toEqual([
      { title: "Gmail (work)", sub: "work@example.com" },
      { title: "Inbox", sub: "Saved for x.mail.google.com · ana" },
      { title: "Google", sub: "Saved for accounts.google.com · ana@example.com" },
    ]);
  });

  it("fills a related site's login only as the person's pick", async () => {
    const here = await popup({ related: [google] });
    await vi.waitFor(() => {
      expect(labels(here)).toEqual(["Related sites"]);
    });
    here.querySelector<HTMLButtonElement>(".row .btn")?.click();
    await vi.waitFor(() => {
      expect(sent.some((m) => m.type === "popup_fill")).toBe(true);
    });
    expect(sent.filter((m) => m.type === "popup_fill")).toEqual([{ type: "popup_fill", item: "g1", parent: true }]);
  });

  it("is absent when klavd offers none (an older klavd sends no `related`)", async () => {
    const here = await popup({ logins: [login("l1", "Gmail", { username: "ana@example.com", relation: "exact" })] });
    await vi.waitFor(() => {
      expect(labels(here)).toEqual(["On mail.google.com"]);
    });
  });
});
