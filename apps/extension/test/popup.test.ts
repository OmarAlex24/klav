// @vitest-environment jsdom
// The popup's «On this page» (`ui/popup.ts`) and the «Related sites» group
// (ADR 0025 §5): after the page's logins and the «Saved for a subdomain»
// group, with the saved host first in each row; «Fill» asks for the fill as a
// pick (`parent`), so klavd fills it only with `chosen`.
import { beforeEach, describe, expect, it, vi } from "vitest";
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
