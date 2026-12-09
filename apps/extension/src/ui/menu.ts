/**
 * The field menu: an extension page the content script frames under a
 * field. It shows what matches the frame's site (only names, never values)
 * and asks the background to fill the one the person clicks. A search
 * pinned under the header filters those rows as the person types; «All of
 * Klav» opens the central palette for the same field, its search starting
 * from what they typed. On a later step of a sign-in, the logins of the
 * account the page names go first, each within its own group.
 *
 * When the page waits for a passkey in this frame (conditional mediation,
 * ADR 0020 P9), the site's passkeys in Klav go first, with «Use another
 * device» for the browser's own: picking one opens Klav's frame to
 * confirm presence.
 */
import { type MessageKey, localizePage, t, tNodes } from "../shared/i18n";
import { ask } from "../shared/messages";
import type { Group, MenuState, PageMessage } from "../shared/messages";
import type { PasskeyCandidate } from "../shared/passkey";
import type { Suggestion } from "../shared/protocol";
import { writeWith } from "../background/clipboard";
import { h } from "./dom";
import { generatorPanel, historyPanel } from "./generator";
import { framePage } from "./frame";
import { COVERED, personClicked } from "./guard";
import { alertText, frameHead, keyboard, lockedForm, say, shortcutKey } from "./inpage";
import { icon } from "./kit";
import { siteTile } from "./siteicon";
import { stopText } from "./strings";

localizePage();
const root = document.getElementById("menu") as HTMLElement;
const page = framePage("menu", root);
const menuId = page.id;

const TITLES: Record<Group, MessageKey> = { login: "group_logins", card: "group_cards", identity: "group_addresses" };

function render(...children: (Node | null)[]): void {
  root.replaceChildren(...children.filter((c): c is Node => c !== null));
  page.resize();
}

function choices(): HTMLButtonElement[] {
  return [...root.querySelectorAll<HTMLButtonElement>(".choice")];
}

/**
 * A fill or a passkey is on its way (it may wait for Touch ID or the
 * master password): until it answers, nothing else in the menu acts. Opening
 * the palette now would close the menu, and with it the fill.
 */
let busy = false;

function disableAll(disabled: boolean): void {
  busy = disabled;
  for (const el of root.querySelectorAll<HTMLButtonElement | HTMLInputElement>(".choice, .menu-all, .menu-search-input")) el.disabled = disabled;
}

/** What the menu's search looks in, per row: its title, account, site and where it is saved. */
const words = new WeakMap<HTMLElement, string>();

function searchable<T extends HTMLElement>(row: T, ...parts: (string | undefined)[]): T {
  words.set(row, parts.filter(Boolean).join(" ").toLowerCase());
  return row;
}

/**
 * `items` with the ones whose account is `hint` (case aside) first, the
 * rest in their order. Only within one group: a login of a subdomain or a
 * related site never moves above the page's own, and fills only on a pick.
 */
function accountFirst<T>(items: T[], name: (item: T) => string | undefined, hint: string | undefined): T[] {
  const want = hint?.trim().toLowerCase();
  if (!want) return items;
  const named = (item: T): boolean => name(item)?.trim().toLowerCase() === want;
  return [...items.filter(named), ...items.filter((item) => !named(item))];
}

function covered(slot: HTMLElement): () => void {
  return () => {
    say(slot, COVERED);
    page.resize();
  };
}

/** Asks the background to fill from a row; says why when nothing went in. */
function askFill(slot: HTMLElement, message: PageMessage): void {
  disableAll(true);
  ask<{ filled: number }>(message).then(
    ({ filled }) => {
      if (filled > 0) return;
      say(slot, t("nowhere_form"));
      disableAll(false);
      page.resize();
    },
    (e: unknown) => {
      say(slot, alertText(e));
      disableAll(false);
      page.resize();
    },
  );
}

/**
 * One row: the item's initial, its title and who/what it is, and ↵ on the
 * focused row. `picked`: a login saved for a subdomain of the page or for
 * a related site (ADR 0025 §2 and §5), with the host it was saved for in
 * view; it fills only because the person picked it.
 */
function choice(s: Suggestion, slot: HTMLElement, state: MenuState, part?: "totp" | "pending" | "picked"): HTMLButtonElement {
  const sub =
    part === "totp"
      ? [t("code"), s.username || s.location].filter(Boolean).join(" · ")
      : part === "pending"
        ? [t("pending_choice"), s.username].filter(Boolean).join(" · ")
        : part === "picked"
          ? // The saved host first: it stays in view when the line is cut.
            [t("saved_for", s.site ?? ""), s.username].filter(Boolean).join(" · ")
          : (s.username ?? s.hint ?? s.location);
  const fillPart = part === "picked" ? undefined : part;
  const button = h(
    "button",
    { class: "choice", type: "button", "data-id": s.id },
    // A login or a code of this page: the page's icon.
    s.kind === "login" || s.kind === "totp" ? siteTile(s.title, state.host, state.page) : siteTile(s.title),
    h("span", { class: "row-main" }, h("span", { class: "row-title" }, s.title), h("span", { class: "row-sub" }, sub)),
    h("span", { class: "kbd choice-enter", "aria-hidden": "true" }, "↵"),
  );
  button.addEventListener("click", (event) => {
    if (!personClicked(event, covered(slot))) return;
    askFill(slot, { type: "menu_fill", menuId, item: s.id, ...(fillPart ? { part: fillPart } : {}), ...(part === "picked" ? { parent: true } : {}) });
  });
  return searchable(button, s.title, s.username, s.site, s.hint, s.location);
}

/**
 * A saved email address, on a field that takes the account (ADR 0025 §6):
 * Klav types the address into this field and nothing else, never a
 * password, whatever site the page is.
 */
function emailChoice(email: string, slot: HTMLElement): HTMLButtonElement {
  const button = h(
    "button",
    { class: "choice", type: "button" },
    siteTile(email),
    h("span", { class: "row-main" }, h("span", { class: "row-title" }, email), h("span", { class: "row-sub" }, t("email_only"))),
    h("span", { class: "kbd choice-enter", "aria-hidden": "true" }, "↵"),
  );
  button.addEventListener("click", (event) => {
    if (!personClicked(event, covered(slot))) return;
    askFill(slot, { type: "menu_email", menuId, email });
  });
  return searchable(button, email);
}

/** A passkey the page waits for (conditional mediation): Klav's frame confirms presence. */
function passkeyChoice(c: PasskeyCandidate, slot: HTMLElement, state: MenuState): HTMLButtonElement {
  const button = h(
    "button",
    { class: "choice", type: "button", "data-id": c.item },
    siteTile(c.title, state.host, state.page),
    h(
      "span",
      { class: "row-main" },
      h("span", { class: "row-title" }, c.title),
      h("span", { class: "row-sub" }, [t("passkey"), c.user_name].filter(Boolean).join(" · ")),
    ),
    h("span", { class: "kbd choice-enter", "aria-hidden": "true" }, "↵"),
  );
  button.addEventListener("click", (event) => {
    if (!personClicked(event, covered(slot))) return;
    disableAll(true);
    ask({ type: "menu_passkey", menuId, item: c.item }).catch((e: unknown) => {
      say(slot, alertText(e));
      disableAll(false);
      page.resize();
    });
  });
  return searchable(button, c.title, c.user_name);
}

/** «Use another device» while the page waits for a passkey: the browser's own. */
function otherDeviceRow(slot: HTMLElement): HTMLButtonElement {
  const button = h(
    "button",
    { class: "choice choice-quiet", type: "button" },
    h("span", { class: "tile tile-dashed", "aria-hidden": "true" }, icon("key")),
    h(
      "span",
      { class: "row-main" },
      h("span", { class: "row-title" }, t("passkey_other_device")),
      h("span", { class: "row-sub" }, t("passkey_other_device_sub")),
    ),
  );
  button.addEventListener("click", (event) => {
    if (!personClicked(event, covered(slot))) return;
    ask({ type: "menu_passkey_browser", menuId }).catch((e: unknown) => {
      say(slot, alertText(e));
      page.resize();
    });
  });
  return button;
}

/** The palette for this field, its search starting from `query`: only on the person's own click. */
function findAll(event: Event, slot: HTMLElement, query: string): void {
  if (busy || !personClicked(event, covered(slot))) return;
  const q = query.trim();
  void ask({ type: "menu_find", menuId, ...(q ? { query: q } : {}) }).catch((e: unknown) => {
    say(slot, alertText(e));
    page.resize();
  });
}

/** «Search all of Klav for “…”»: the palette with that search, when nothing here matches it. */
function searchAllRow(slot: HTMLElement, query: string): HTMLButtonElement {
  const button = h(
    "button",
    { class: "choice choice-quiet", type: "button" },
    h("span", { class: "tile tile-dashed", "aria-hidden": "true" }, icon("search")),
    h(
      "span",
      { class: "row-main" },
      h("span", { class: "row-title" }, t("search_all_for", t("quote", query))),
      h("span", { class: "row-sub" }, t("find_other_sub")),
    ),
    h("span", { class: "kbd choice-enter", "aria-hidden": "true" }, "↵"),
  );
  button.disabled = busy;
  button.addEventListener("click", (event) => {
    findAll(event, slot, query);
  });
  return button;
}

/**
 * The search pinned under the header, above the rows that scroll. It never
 * takes the focus by itself (the page's field keeps it, so the person can
 * still type there): only a click on it, or `/` once the menu has the
 * keyboard. «All of Klav» opens the palette with what it holds.
 */
function searchBar(slot: HTMLElement): { bar: HTMLElement; input: HTMLInputElement } {
  const input = h("input", {
    class: "menu-search-input",
    type: "search",
    placeholder: t("menu_search"),
    "aria-label": t("menu_search_label"),
    "aria-keyshortcuts": "/",
    autocomplete: "off",
    spellcheck: "false",
  });
  const all = h("button", { class: "menu-all", type: "button", title: t("menu_all_title") }, t("menu_all"));
  all.addEventListener("click", (event) => {
    findAll(event, slot, input.value);
  });
  return { bar: h("div", { class: "menu-search", role: "search" }, icon("search"), input, all), input };
}

/** A group of rows the search filters, with its title when it has one. */
interface Section {
  title?: HTMLElement;
  list: HTMLElement;
  rows: HTMLElement[];
}

/**
 * The generator, for a sign-up or change form: klav-core (WASM) follows
 * the field's rules or the site's, and the password is kept in the
 * generator history before it is typed or copied (ADR 0022).
 */
function generator(slot: HTMLElement, state: MenuState): HTMLElement {
  const box = h("section", { class: "generated" });
  const historySlot = h("span", { class: "generated-end" });
  const head = h(
    "div",
    { class: "generated-head" },
    h("span", { class: "tile tile-dashed", "aria-hidden": "true" }, icon("plus")),
    h("span", { class: "row-main" }, h("span", { class: "row-title" }, t("new_password")), h("span", { class: "row-sub" }, t("new_password_hint"))),
    historySlot,
  );
  const tell = (text: string, tone: "error" | "info" = "error"): void => {
    say(slot, text, tone);
    page.resize();
  };
  const copy = async (value: string): Promise<void> => {
    if (!writeWith(document, value)) {
      tell(t("copy_failed"));
      return;
    }
    await ask({ type: "copied" }).catch(() => undefined);
    tell(t("copied"), "info");
  };
  const showPanel = async (): Promise<void> => {
    const panel = await generatorPanel({
      host: state.host,
      ...(state.rules ? { rules: state.rules } : {}),
      say: tell,
      resized: page.resize,
      copy,
      // Only the person's own click, on a frame nothing covers.
      guard: (event) => personClicked(event, covered(slot)),
      use: async (value) => {
        try {
          const { filled } = await ask<{ filled: number }>({ type: "menu_generated", menuId, value });
          if (filled === 0) tell(t("nowhere_form_password"));
        } catch (e) {
          tell(alertText(e));
        }
      },
      history: () => void showHistory(),
      historyIn: historySlot,
    });
    box.replaceChildren(head, panel);
    page.resize();
  };
  const showHistory = async (): Promise<void> => {
    const panel = await historyPanel({
      say: tell,
      resized: page.resize,
      copy,
      back: () => void showPanel(),
      // Only the person's own click, on a frame nothing covers.
      guard: (event) => personClicked(event, covered(slot)),
    });
    box.replaceChildren(panel);
    page.resize();
  };
  void showPanel();
  return box;
}

function showSuggestions(state: MenuState): void {
  const s = state.suggestions;
  const slot = h("div", { class: "notice-slot" });
  // A sign-in in steps stopped here: say why before anything else.
  if (state.stopped) say(slot, stopText(state.stopped), "info");
  const body: HTMLElement[] = [];
  const sections: Section[] = [];
  /** «No Klav login is for …» and the like: out of the way while the person searches. */
  const notes: HTMLElement[] = [];
  const section = (title: string | undefined, rows: HTMLElement[]): void => {
    const heading = title === undefined ? undefined : h("h2", { class: "section-title" }, title);
    const list = h("div", { class: "list" }, ...rows);
    sections.push({ ...(heading ? { title: heading } : {}), list, rows });
    if (heading) body.push(heading);
    body.push(list);
  };
  const note = (text: HTMLElement): void => {
    notes.push(text);
    body.push(text);
  };
  // On a later step of a sign-in, the account the page names first in each group.
  const first = <T>(items: T[], name: (item: T) => string | undefined): T[] => accountFirst(items, name, state.hintUsername);
  const account = (l: Suggestion): string | undefined => l.username;
  const passkeys = first(state.passkeys ?? [], (c) => c.user_name);
  if (passkeys.length > 0) section(t("group_passkeys"), passkeys.map((c) => passkeyChoice(c, slot, state)));
  const otp = state.role === "otp";
  // Codes first: the login just filled in this tab, then any login with a
  // code, then the codes saved on their own that name the page.
  const offered = otp ? [...(state.recent ? [state.recent] : []), ...first((s?.logins ?? []).filter((l) => l.totp), account), ...first(s?.codes ?? [], account)] : [];
  const withCode = offered.filter((item, i) => offered.findIndex((o) => o.id === item.id) === i);
  if (withCode.length > 0) {
    section(t("one_time_code"), withCode.map((item) => choice(item, slot, state, "totp")));
  } else {
    const lists: Record<Group, Suggestion[]> = { login: first(s?.logins ?? [], account), card: s?.cards ?? [], identity: s?.identities ?? [] };
    // Logins saved for a subdomain of this page, then those of a related
    // site (ADR 0025): each in its own group, after the page's logins, and
    // only for a sign-in field.
    const signIn = state.role === "login" && state.groups.includes("login");
    const parent = signIn ? first(s?.parent ?? [], account) : [];
    const related = signIn ? first(s?.related ?? [], account) : [];
    for (const group of state.groups) {
      const items = lists[group];
      if (items.length === 0) {
        if (group === "login" && state.role !== "new-password" && parent.length === 0 && related.length === 0) {
          if (passkeys.length === 0) {
            note(h("p", { class: "empty" }, ...tNodes("no_login_for_site", h("strong", {}, state.host ?? t("this_page")))));
          }
        }
        continue;
      }
      const title = state.groups.length > 1 || group !== "login" || passkeys.length > 0 ? t(TITLES[group]) : undefined;
      // A login with a pending change (ADR 0022 §5): its new password too,
      // so the person is not locked out if the site took it.
      const rows = items.flatMap((item) =>
        group === "login" && item.pending ? [choice(item, slot, state), choice(item, slot, state, "pending")] : [choice(item, slot, state)],
      );
      section(title, rows);
    }
    if (parent.length > 0) section(t("group_parent"), parent.map((item) => choice(item, slot, state, "picked")));
    if (related.length > 0) section(t("group_related"), related.map((item) => choice(item, slot, state, "picked")));
    // A field that takes the account: the saved addresses, after every
    // login, without the ones a login offered here already has (ADR 0025 §6).
    const usernames = new Set([...(s?.logins ?? []), ...parent, ...related].map((l) => l.username?.toLowerCase()));
    const emails = state.email ? (s?.emails ?? []).filter((e) => !usernames.has(e.toLowerCase())) : [];
    if (emails.length > 0) section(t("group_emails"), emails.map((e) => emailChoice(e, slot)));
    if (body.length === 0 && state.role !== "new-password") {
      note(h("p", { class: "empty" }, state.groups.includes("card") ? t("no_cards") : t("no_addresses")));
    }
  }
  const { bar, input } = searchBar(slot);
  /** Nothing here matches the search: say so, and offer the whole vault with it. */
  const nothing = h("div", { class: "menu-nothing" });
  input.addEventListener("input", () => {
    const query = input.value.trim();
    const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const { title, list, rows } of sections) {
      let left = 0;
      for (const row of rows) {
        const text = words.get(row) ?? "";
        row.hidden = !terms.every((w) => text.includes(w));
        if (!row.hidden) left++;
      }
      list.hidden = left === 0;
      if (title) title.hidden = left === 0;
      shown += left;
    }
    for (const n of notes) n.hidden = terms.length > 0;
    nothing.replaceChildren(
      ...(terms.length > 0 && shown === 0
        ? [h("p", { class: "empty" }, ...tNodes("nothing_matches", h("strong", {}, t("quote", query)))), h("div", { class: "list" }, searchAllRow(slot, query))]
        : []),
    );
    page.resize();
  });
  input.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    // Enter in the search: the first row left (or «Search all of Klav»), as in the palette.
    root.querySelector<HTMLButtonElement>(".choice:not(:disabled):not([hidden])")?.focus();
  });
  const foot = passkeys.length > 0 ? h("div", { class: "list list-foot" }, otherDeviceRow(slot)) : null;
  const scroll = h("div", { class: "scroll" }, slot, ...body, nothing, foot);
  if (state.role === "new-password") scroll.insertBefore(generator(slot, state), slot.nextSibling);
  render(h("div", { class: "pinned" }, frameHead(state.host, shortcutKey()), bar), scroll);
  // Opened from the keyboard, the frame has the focus: start on the first
  // choice. Never in the search: someone typing a password into the page
  // would see it there in plain text, so it waits for a click or `/`.
  if (document.hasFocus()) choices()[0]?.focus();
}

async function load(): Promise<void> {
  try {
    const state = await ask<MenuState>({ type: "menu_load", menuId });
    if (!state.status.logged_in) {
      render(
        frameHead(state.host),
        h("p", { class: "empty" }, ...tNodes("no_account_run", h("strong", {}, "klav login"))),
      );
    } else if (!state.status.unlocked) {
      render(frameHead(state.host, shortcutKey()), lockedForm(state.status, () => void load()));
    } else {
      showSuggestions(state);
    }
  } catch (e) {
    render(frameHead(undefined), h("p", { class: "notice", role: "alert" }, alertText(e)));
  }
}

keyboard(root, page.close);
// `/` in the menu: its search. Only once the frame has the keyboard, so
// never while the person types in the page's field.
document.addEventListener("keydown", (event) => {
  if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
  const at = document.activeElement;
  if (at instanceof HTMLInputElement || at instanceof HTMLTextAreaElement || at instanceof HTMLSelectElement) return;
  const search = root.querySelector<HTMLInputElement>(".menu-search-input");
  if (!search) return;
  event.preventDefault();
  search.focus();
});
void load();
