// @vitest-environment jsdom
// The field menu (`ui/menu.ts`) on a one-time code field: the login just
// filled first, then the page's logins with a code, then the codes saved on
// their own that name the page, each once. A page with only a code saved on
// its own offers it, never «No Klav login is for …».
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { MenuState } from "../src/shared/messages";
import type { DaemonStatus, Suggestion } from "../src/shared/protocol";

vi.mock("../src/shared/wasm", () => ({ klavCore: () => Promise.reject(new Error("no wasm in tests")) }));

let state: MenuState | undefined;
const chrome = (globalThis as unknown as { chrome: Record<string, unknown> }).chrome;
Object.assign(chrome, {
  runtime: {
    id: "klav",
    getURL: (path: string) => `chrome-extension://klav/${path}`,
    sendMessage: (message: { type: string }) => Promise.resolve({ ok: true, value: message.type === "menu_load" ? state : null }),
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
const item = (id: string, kind: Suggestion["kind"], title: string, extra: Partial<Suggestion> = {}): Suggestion => ({ id, kind, title, location: "Personal/General", ...extra });

/** Opens the menu for `over` and returns its rows once drawn. */
async function menu(over: Partial<MenuState>): Promise<HTMLElement> {
  state = { groups: ["login"], role: "otp", status: unlocked, host: "app.northflank.com", page: "https://app.northflank.com/login/2fa", ...over };
  const main = document.createElement("main");
  main.id = "menu";
  document.body.replaceChildren(main);
  location.hash = "#m1";
  vi.resetModules();
  await import("../src/ui/menu");
  const root = document.getElementById("menu") as HTMLElement;
  await vi.waitFor(() => {
    expect(root.querySelector(".choice, .empty")).not.toBeNull();
  });
  return root;
}

const titles = (root: HTMLElement): string[] => [...root.querySelectorAll(".scroll > .list:not(.list-foot) .choice .row-title")].map((t) => t.textContent);

beforeEach(() => {
  state = undefined;
});

describe("the menu of a one-time code field", () => {
  it("offers a code saved on its own when the page has no login", async () => {
    const root = await menu({ suggestions: { host: "app.northflank.com", logins: [], codes: [item("c1", "totp", "Northflank", { totp: true })], cards: [], identities: [] } });
    expect(root.querySelector(".section-title")?.textContent).toBe("One-time code");
    expect(titles(root)).toEqual(["Northflank"]);
    expect(root.querySelector(".choice")?.getAttribute("data-id")).toBe("c1");
    expect(root.textContent).not.toContain("No Klav login is for");
  });

  it("lists the login just filled, the page's logins with a code and then the codes on their own, each once", async () => {
    const recent = item("l1", "login", "Acme", { username: "ana", totp: true });
    const root = await menu({
      recent,
      suggestions: {
        host: "acme.example",
        logins: [recent, item("l2", "login", "Acme (work)", { totp: true }), item("l3", "login", "Acme (no code)")],
        codes: [item("c1", "totp", "Second factor", { totp: true })],
        cards: [],
        identities: [],
      },
    });
    expect(titles(root)).toEqual(["Acme", "Acme (work)", "Second factor"]);
  });

  it("still says there is no login on a page with no code (an older klavd sends no codes)", async () => {
    const root = await menu({ suggestions: { host: "app.northflank.com", logins: [], cards: [], identities: [] } });
    expect(root.querySelector(".empty")?.textContent).toContain("No Klav login is for app.northflank.com.");
    expect(titles(root)).toEqual([]);
  });

  it("offers no code saved on its own on a sign-in field", async () => {
    const root = await menu({ role: "login", suggestions: { host: "app.northflank.com", logins: [], codes: [item("c1", "totp", "Northflank", { totp: true })], cards: [], identities: [] } });
    expect(titles(root)).toEqual([]);
    expect(root.querySelector(".empty")?.textContent).toContain("No Klav login is for app.northflank.com.");
  });
});

describe("the menu of a sign-in field (ADR 0025 §5 and §6)", () => {
  const sections = (root: HTMLElement): string[] => [...root.querySelectorAll(".section-title")].map((t) => t.textContent);

  it("offers a related site's login apart, with the host it was saved for", async () => {
    const google = item("g1", "login", "Google", { username: "ana@example.com", relation: "related", site: "accounts.google.com" });
    const root = await menu({ role: "login", host: "mail.google.com", page: "https://mail.google.com/", suggestions: { host: "mail.google.com", logins: [], related: [google], cards: [], identities: [] } });
    expect(sections(root)).toEqual(["Related sites"]);
    expect(titles(root)).toEqual(["Google"]);
    // The saved host first, so a long username never hides it.
    expect(root.querySelector(".choice .row-sub")?.textContent).toBe("Saved for accounts.google.com · ana@example.com");
    expect(root.textContent).not.toContain("No Klav login is for");
  });

  it("offers the saved emails only on a field that takes the account, after the logins, without a login's own", async () => {
    // Addresses come as they were saved: a login's own counts in any case.
    const suggestions = {
      host: "news.example",
      logins: [item("l1", "login", "News", { username: "ana@example.com" })],
      cards: [],
      identities: [],
      emails: ["Ana@Example.com", "Work@Example.net"],
    };
    let root = await menu({ role: "login", suggestions });
    expect(titles(root)).toEqual(["News"]);
    expect(sections(root)).toEqual([]);
    root = await menu({ role: "login", email: true, suggestions });
    expect(titles(root)).toEqual(["News", "Work@Example.net"]);
    expect(sections(root)).toEqual(["Saved email addresses"]);
    expect(root.textContent).toContain("Email only, no password");
  });

  it("offers the saved emails on a site with no login, under the notice that none is for it", async () => {
    const root = await menu({ role: "login", email: true, host: "shop.example", suggestions: { host: "shop.example", logins: [], cards: [], identities: [], emails: ["ana@example.com"] } });
    expect(root.querySelector(".empty")?.textContent).toContain("No Klav login is for shop.example.");
    expect(titles(root)).toEqual(["ana@example.com"]);
  });
});
