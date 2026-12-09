// @vitest-environment jsdom
// The field menu (`ui/menu.ts`) on a one-time code field: the login just
// filled first, then the page's logins with a code, then the codes saved on
// their own that name the page, each once. A page with only a code saved on
// its own offers it, never «No Klav login is for …». The search pinned at
// the top filters the rows and hands what was typed to the palette; on a
// later step of a sign-in, the account the page names goes first in its group.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MenuState, PageMessage } from "../src/shared/messages";
import type { DaemonStatus, Suggestion } from "../src/shared/protocol";

vi.mock("../src/shared/wasm", () => ({ klavCore: () => Promise.reject(new Error("no wasm in tests")) }));
// A click in these tests is the person's, on a frame they can see.
vi.mock("../src/ui/guard", () => ({ COVERED: "covered", personClicked: () => true }));

let state: MenuState | undefined;
const sent: PageMessage[] = [];
/** What klavd answers to a fill; a test may hold it to see the menu while it waits. */
let fillAnswer: () => Promise<unknown> = () => Promise.resolve({ filled: 1 });
const chrome = (globalThis as unknown as { chrome: Record<string, unknown> }).chrome;
Object.assign(chrome, {
  runtime: {
    id: "klav",
    getURL: (path: string) => `chrome-extension://klav/${path}`,
    sendMessage: (message: PageMessage) => {
      sent.push(message);
      if (message.type === "menu_load") return Promise.resolve({ ok: true, value: state });
      if (message.type === "menu_fill") return fillAnswer().then((value) => ({ ok: true, value }));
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
  sent.length = 0;
  fillAnswer = () => Promise.resolve({ filled: 1 });
  (document.activeElement as HTMLElement | null)?.blur();
});

afterEach(() => {
  vi.restoreAllMocks();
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

describe("the search pinned at the top", () => {
  const search = (root: HTMLElement): HTMLInputElement => {
    const input = root.querySelector<HTMLInputElement>(".pinned .menu-search-input");
    if (!input) throw new Error("no search");
    return input;
  };
  const type = (root: HTMLElement, text: string): void => {
    const input = search(root);
    input.value = text;
    input.dispatchEvent(new Event("input"));
  };
  const shown = (root: HTMLElement): string[] => [...root.querySelectorAll(".scroll .choice:not([hidden]) .row-title")].map((t) => t.textContent);
  const headings = (root: HTMLElement): string[] => [...root.querySelectorAll(".section-title:not([hidden])")].map((t) => t.textContent);
  const key = (k: string, mods: KeyboardEventInit = {}): void => {
    document.activeElement?.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true, ...mods }));
  };
  const finds = (): PageMessage[] => sent.filter((m) => m.type === "menu_find");
  // Six accounts of the same site and one of a related site: more than the menu shows at once.
  const many = {
    host: "accounts.google.com",
    logins: ["ana@gmail.com", "bea@gmail.com", "carlos@gmail.com", "dani@gmail.com", "eva@gmail.com", "desarrollo@sirium.com.mx"].map((u, i) =>
      item(`l${String(i)}`, "login", i === 5 ? "Google (work)" : "Google", { username: u }),
    ),
    related: [item("r1", "login", "YouTube", { username: "ana", relation: "related", site: "youtube.com" })],
    cards: [],
    identities: [],
  };
  const open = (over: Partial<MenuState> = {}): Promise<HTMLElement> =>
    menu({ role: "login", host: "accounts.google.com", page: "https://accounts.google.com/v3/signin/challenge/pwd", suggestions: many, ...over });

  it("sits under the header, above the rows that scroll, and leaves the focus in the page's field", async () => {
    vi.spyOn(document, "hasFocus").mockReturnValue(false);
    const root = await open();
    const pinned = root.querySelector(".pinned");
    expect(pinned?.firstElementChild?.classList.contains("head")).toBe(true);
    expect(pinned?.nextElementSibling?.classList.contains("scroll")).toBe(true);
    expect(root.querySelector(".scroll .menu-search")).toBeNull();
    expect(document.activeElement).not.toBe(search(root));
    expect(root.contains(document.activeElement)).toBe(false);
    // No row at the bottom any more: the search took its place.
    expect(root.querySelector(".list-foot")).toBeNull();
  });

  it("filters the rows by title, account and saved site as the person types", async () => {
    const root = await open();
    expect(shown(root)).toHaveLength(7);
    type(root, "sirium");
    expect(shown(root)).toEqual(["Google (work)"]);
    type(root, "  GOOGLE   work ");
    expect(shown(root)).toEqual(["Google (work)"]);
    type(root, "youtube.com");
    expect(shown(root)).toEqual(["YouTube"]);
    expect(headings(root)).toEqual(["Related sites"]);
    type(root, "ana");
    expect(shown(root)).toEqual(["Google", "YouTube"]);
    type(root, "");
    expect(shown(root)).toHaveLength(7);
    expect(headings(root)).toEqual(["Related sites"]);
  });

  it("offers the whole vault with the words typed when nothing here matches", async () => {
    const root = await open();
    type(root, "github");
    expect(shown(root)).toEqual(["Search all of Klav for “github”"]);
    expect(root.querySelector(".empty")?.textContent).toBe("Nothing matches “github”.");
    root.querySelector<HTMLButtonElement>(".menu-nothing .choice")?.click();
    await vi.waitFor(() => {
      expect(finds()).toEqual([{ type: "menu_find", menuId: "m1", query: "github" }]);
    });
  });

  it("opens the palette from «All of Klav…» with what was typed, or with nothing", async () => {
    const root = await open();
    const all = root.querySelector<HTMLButtonElement>(".pinned .menu-all");
    expect(all?.textContent).toBe("All of Klav…");
    all?.click();
    type(root, " work ");
    all?.click();
    await vi.waitFor(() => {
      expect(finds()).toEqual([
        { type: "menu_find", menuId: "m1" },
        { type: "menu_find", menuId: "m1", query: "work" },
      ]);
    });
  });

  it("hides «No Klav login is for …» while the person searches", async () => {
    const root = await menu({ role: "login", host: "shop.example", suggestions: { host: "shop.example", logins: [], cards: [], identities: [] } });
    const empty = root.querySelector<HTMLElement>(".scroll > .empty");
    expect(empty?.textContent).toContain("No Klav login is for shop.example.");
    type(root, "shop");
    expect(empty?.hidden).toBe(true);
    expect(shown(root)).toEqual(["Search all of Klav for “shop”"]);
    type(root, "");
    expect(empty?.hidden).toBe(false);
    expect(shown(root)).toEqual([]);
  });

  it("keeps the keyboard: / to the search, ↓ over the rows left, Enter from the search", async () => {
    vi.spyOn(document, "hasFocus").mockReturnValue(true);
    const root = await open();
    // Opened from the keyboard: the first row, not the search.
    expect(document.activeElement?.getAttribute("data-id")).toBe("l0");
    // A shortcut with `/` (⌘/, Ctrl+/) is not a jump to the search.
    for (const mods of [{ ctrlKey: true }, { metaKey: true }, { altKey: true }]) {
      key("/", mods);
      expect(document.activeElement?.getAttribute("data-id")).toBe("l0");
    }
    key("/");
    expect(document.activeElement).toBe(search(root));
    type(root, "work");
    key("ArrowDown");
    expect(document.activeElement?.getAttribute("data-id")).toBe("l5");
    search(root).focus();
    key("Enter");
    expect(document.activeElement?.getAttribute("data-id")).toBe("l5");
    // `/` typed in the search is a character, not a jump.
    search(root).focus();
    key("/");
    expect(document.activeElement).toBe(search(root));
  });

  it("never starts in the search, even opened from the keyboard with nothing to choose", async () => {
    // A password typed on there would show in plain text: only a click or `/` moves it.
    vi.spyOn(document, "hasFocus").mockReturnValue(true);
    const root = await menu({ role: "login", host: "shop.example", suggestions: { host: "shop.example", logins: [], cards: [], identities: [] } });
    expect(document.activeElement).not.toBe(search(root));
    expect(root.contains(document.activeElement)).toBe(false);
  });

  it("stays still while a fill is on its way, so opening the palette cannot drop it", async () => {
    let answer: (value: unknown) => void = () => undefined;
    fillAnswer = () =>
      new Promise((resolve) => {
        answer = resolve;
      });
    const root = await open();
    root.querySelector<HTMLButtonElement>('.choice[data-id="l5"]')?.click();
    await vi.waitFor(() => {
      expect(sent.some((m) => m.type === "menu_fill")).toBe(true);
    });
    const all = root.querySelector<HTMLButtonElement>(".menu-all");
    expect(all?.disabled).toBe(true);
    expect(search(root).disabled).toBe(true);
    expect([...root.querySelectorAll<HTMLButtonElement>(".choice")].every((c) => c.disabled)).toBe(true);
    // A search that was already under way: its «Search all of Klav» comes disabled, and does nothing.
    type(root, "github");
    const row = root.querySelector<HTMLButtonElement>(".menu-nothing .choice");
    expect(row?.disabled).toBe(true);
    row?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    all?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    expect(finds()).toEqual([]);
    // Nothing went in: everything is back, and says why.
    answer({ filled: 0 });
    await vi.waitFor(() => {
      expect(all?.disabled).toBe(false);
    });
    expect(search(root).disabled).toBe(false);
    expect(row?.disabled).toBe(false);
    expect(root.querySelector(".notice")?.textContent).toBeTruthy();
    all?.click();
    await vi.waitFor(() => {
      expect(finds()).toEqual([{ type: "menu_find", menuId: "m1", query: "github" }]);
    });
  });
});

describe("a later step of a sign-in: the account the page names first", () => {
  const sections = (root: HTMLElement): string[] => [...root.querySelectorAll(".section-title")].map((t) => t.textContent);
  const ids = (root: HTMLElement): (string | null)[] => [...root.querySelectorAll(".scroll .choice")].map((c) => c.getAttribute("data-id"));

  it("lists the logins of that account first, case aside, and the rest in their order", async () => {
    const logins = [
      item("a", "login", "Google", { username: "ana@gmail.com" }),
      item("b", "login", "Google", { username: "bea@gmail.com" }),
      item("w", "login", "Google (work)", { username: "Desarrollo@Sirium.com.mx" }),
      item("c", "login", "Google", { username: "carlos@gmail.com" }),
    ];
    const suggestions = { host: "accounts.google.com", logins, cards: [], identities: [] };
    let root = await menu({ role: "login", suggestions, hintUsername: "desarrollo@sirium.com.mx" });
    expect(ids(root)).toEqual(["w", "a", "b", "c"]);
    root = await menu({ role: "login", suggestions });
    expect(ids(root)).toEqual(["a", "b", "w", "c"]);
  });

  it("moves it only within its own group: a subdomain's or related site's login stays below and fills only on a pick", async () => {
    const hint = "ana@example.com";
    const root = await menu({
      role: "login",
      hintUsername: hint,
      suggestions: {
        host: "accounts.google.com",
        logins: [item("l1", "login", "Google", { username: "bea@example.com" }), item("l2", "login", "Google (2)", { username: "carlos@example.com" })],
        parent: [item("p1", "login", "Inbox", { username: "zoe", relation: "parent", site: "x.accounts.google.com" }), item("p2", "login", "Inbox (Ana)", { username: hint, relation: "parent", site: "y.accounts.google.com" })],
        related: [item("r1", "login", "YouTube", { username: "zoe", relation: "related", site: "youtube.com" }), item("r2", "login", "Gmail", { username: "ANA@example.com", relation: "related", site: "gmail.com" })],
        cards: [],
        identities: [],
      },
    });
    expect(sections(root)).toEqual(["Saved for a subdomain", "Related sites"]);
    expect(ids(root)).toEqual(["l1", "l2", "p2", "p1", "r2", "r1"]);
    root.querySelector<HTMLButtonElement>('.choice[data-id="r2"]')?.click();
    await vi.waitFor(() => {
      expect(sent.find((m) => m.type === "menu_fill")).toEqual({ type: "menu_fill", menuId: "m1", item: "r2", parent: true });
    });
  });

  it("on a code field, keeps the login just filled first, then that account's", async () => {
    const recent = item("l1", "login", "Acme", { username: "ana", totp: true });
    const root = await menu({
      role: "otp",
      recent,
      hintUsername: "work",
      suggestions: {
        host: "acme.example",
        logins: [recent, item("l2", "login", "Acme (home)", { username: "home", totp: true }), item("l3", "login", "Acme (work)", { username: "work", totp: true })],
        codes: [item("c1", "totp", "Second factor", { totp: true })],
        cards: [],
        identities: [],
      },
    });
    expect(ids(root)).toEqual(["l1", "l3", "l2", "c1"]);
  });
});
