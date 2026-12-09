// @vitest-environment jsdom
// The palette (`ui/find.ts`) and the «Related sites» group (ADR 0025 §5):
// after the page's logins and the «Saved for a subdomain» group, the saved
// host first in each row, and a pick that asks for the fill as a pick
// (`parent`), so klavd fills it only with `chosen`. A login of a related site
// is never listed again among the other sites' logins.
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { FindState, PageMessage } from "../src/shared/messages";
import type { DaemonStatus, ItemSummary, Suggestion } from "../src/shared/protocol";

vi.mock("../src/shared/wasm", () => ({ klavCore: () => Promise.reject(new Error("no wasm in tests")) }));
// A click in these tests is the person's, on a frame they can see.
vi.mock("../src/ui/guard", () => ({ COVERED: "covered", personClicked: () => true }));

let state: FindState | undefined;
let vault: ItemSummary[] = [];
const sent: PageMessage[] = [];
const chrome = (globalThis as unknown as { chrome: Record<string, unknown> }).chrome;
Object.assign(chrome, {
  runtime: {
    id: "klav",
    getURL: (path: string) => `chrome-extension://klav/${path}`,
    sendMessage: (message: PageMessage) => {
      sent.push(message);
      if (message.type === "find_load") return Promise.resolve({ ok: true, value: state });
      if (message.type === "daemon" && message.request.op === "list") return Promise.resolve({ ok: true, value: vault });
      if (message.type === "find_fill") return Promise.resolve({ ok: true, value: { filled: 1 } });
      return Promise.resolve({ ok: true, value: null });
    },
  },
  storage: { local: { get: () => Promise.resolve({}) } },
});
Object.assign(globalThis, {
  ResizeObserver: class {
    observe(): void {}
    disconnect(): void {}
  },
  fetch: () => Promise.reject(new Error("no network in tests")),
});

const unlocked = { logged_in: true, unlocked: true, touch_id: { available: false, enrolled: false } } as unknown as DaemonStatus;
const login = (id: string, title: string, extra: Partial<Suggestion> = {}): Suggestion => ({ id, kind: "login", title, location: "Personal/General", ...extra });
const summary = (id: string, title: string, url: string): ItemSummary =>
  ({ id, kind: "login", title, username: "ana", urls: [url], vault: "Personal", project: "General" }) as unknown as ItemSummary;

/** Opens the palette on `mail.google.com` with these suggestions; its root once drawn. */
async function palette(over: Partial<FindState["suggestions"]> = {}, initialQuery?: string): Promise<HTMLElement> {
  state = {
    status: unlocked,
    host: "mail.google.com",
    page: "https://mail.google.com/",
    suggestions: { host: "mail.google.com", logins: [], cards: [], identities: [], ...over },
    ...(initialQuery ? { initialQuery } : {}),
  };
  const main = document.createElement("main");
  main.id = "find";
  document.body.replaceChildren(main);
  location.hash = "#f1";
  vi.resetModules();
  await import("../src/ui/find");
  const root = document.getElementById("find") as HTMLElement;
  await vi.waitFor(() => {
    expect(root.querySelector(".results")).not.toBeNull();
  });
  return root;
}

const sections = (root: HTMLElement): string[] => [...root.querySelectorAll(".results .section-title")].map((t) => t.textContent);
const rows = (root: HTMLElement): { title: string | null; sub: string | null }[] =>
  [...root.querySelectorAll(".results .choice")].map((c) => ({ title: c.querySelector(".row-title")?.textContent ?? null, sub: c.querySelector(".row-sub")?.textContent ?? null }));

beforeEach(() => {
  state = undefined;
  vault = [];
  sent.length = 0;
});

describe("the palette's «Related sites» group (ADR 0025 §5)", () => {
  const google = login("g1", "Google", { username: "ana@example.com", relation: "related", site: "accounts.google.com" });

  it("comes after the page's logins and the subdomain group, with the saved host first", async () => {
    const root = await palette({
      logins: [login("l1", "Gmail (work)", { username: "work@example.com", relation: "exact" })],
      parent: [login("p1", "Inbox", { username: "ana", relation: "parent", site: "x.mail.google.com" })],
      related: [google],
    });
    expect(sections(root)).toEqual(["On mail.google.com", "Saved for a subdomain", "Related sites"]);
    expect(rows(root)).toEqual([
      { title: "Gmail (work)", sub: "work@example.com" },
      { title: "Inbox", sub: "Saved for x.mail.google.com · ana" },
      { title: "Google", sub: "Saved for accounts.google.com · ana@example.com" },
    ]);
  });

  it("fills a related site's login only as the person's pick", async () => {
    const root = await palette({ related: [google] });
    // A related site's login is not one of the page's.
    expect(root.querySelector(".results .empty")?.textContent).toBe("No Klav login is for mail.google.com.");
    root.querySelector<HTMLButtonElement>(".results .choice")?.click();
    await vi.waitFor(() => {
      expect(sent.some((m) => m.type === "find_fill")).toBe(true);
    });
    expect(sent.find((m) => m.type === "find_fill")).toEqual({ type: "find_fill", findId: "f1", item: "g1", parent: true });
    // One click, no confirmation of another site.
    expect(root.querySelector(".confirm")).toBeNull();
  });

  it("is found by the host it was saved for, and never listed again among other sites", async () => {
    vault = [summary("g1", "Google", "https://accounts.google.com"), summary("o1", "GitHub", "https://github.com")];
    const root = await palette({ related: [google] });
    await vi.waitFor(() => {
      expect(sections(root)).toEqual(["Related sites", "Other logins"]);
    });
    expect(rows(root).map((r) => r.title)).toEqual(["Google", "GitHub"]);
    const search = root.querySelector<HTMLInputElement>(".find-input");
    if (!search) throw new Error("no search box");
    search.value = "accounts.google";
    search.dispatchEvent(new Event("input"));
    expect(sections(root)).toEqual(["Related sites"]);
    expect(rows(root).map((r) => r.title)).toEqual(["Google"]);
  });

  it("is absent when klavd offers none (an older klavd sends no `related`)", async () => {
    const root = await palette({ logins: [login("l1", "Gmail", { username: "ana@example.com", relation: "exact" })] });
    expect(sections(root)).toEqual(["On mail.google.com"]);
  });
});

describe("the palette opened from the field menu's search", () => {
  it("starts from the words typed there, already filtering, with the search focused", async () => {
    vault = [summary("o1", "GitHub", "https://github.com"), summary("o2", "GitLab", "https://gitlab.com")];
    const root = await palette({ logins: [login("l1", "Gmail", { username: "ana@example.com", relation: "exact" })] }, "github");
    const search = root.querySelector<HTMLInputElement>(".find-input");
    expect(search?.value).toBe("github");
    expect(document.activeElement).toBe(search);
    await vi.waitFor(() => {
      expect(rows(root).map((r) => r.title)).toEqual(["GitHub"]);
    });
    expect(sections(root)).toEqual(["Other logins"]);
  });

  it("starts empty without them, as from the shortcut", async () => {
    const root = await palette({ logins: [login("l1", "Gmail", { username: "ana@example.com", relation: "exact" })] });
    expect(root.querySelector<HTMLInputElement>(".find-input")?.value).toBe("");
    expect(rows(root).map((r) => r.title)).toEqual(["Gmail"]);
  });
});
