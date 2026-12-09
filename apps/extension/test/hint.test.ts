// @vitest-environment jsdom
// The account a later step of a sign-in is for (`accountHint`), as Google's
// password step shows it: a hidden account box and an account chip. Only
// from a box that holds the account or a chip's attributes: a password box,
// or a box that says it holds a password or a code, is never read. jsdom
// has no layout, so visibility is passed in (`[hidden]` stands for it).
import { beforeEach, describe, expect, it } from "vitest";
import { accountHint, fieldsOf, scopeOf } from "../src/content/detect";

const hidden = (el: Element): boolean => el.closest("[hidden]") === null;

function page(html: string): void {
  const parsed = new DOMParser().parseFromString(html, "text/html");
  document.body.replaceChildren(...[...parsed.body.childNodes].map((n) => document.importNode(n, true)));
}

function byId(id: string): HTMLInputElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`no #${id}`);
  return el as HTMLInputElement;
}

/** The hint for the field `#id`, as the content script asks for it when its menu opens. */
function hintFor(id: string, visible = hidden): string | undefined {
  const el = byId(id);
  const all = fieldsOf(scopeOf(el));
  const field = all.find((f) => f.el === el);
  if (!field) throw new Error(`#${id} is not a field`);
  return accountHint(field, all, visible);
}

/** A box whose value must never be read: reading it fails the test. */
function sealed(...ids: string[]): string[] {
  const reads: string[] = [];
  for (const id of ids) {
    Object.defineProperty(byId(id), "value", {
      get(): string {
        reads.push(id);
        throw new Error(`read the value of #${id}`);
      },
    });
  }
  return reads;
}

const GOOGLE_STEP_2 = `
  <div class="chip" data-email="desarrollo@sirium.com.mx">desarrollo@sirium.com.mx</div>
  <form id="challenge">
    <div hidden><input type="email" id="identifier" name="identifier" autocomplete="username" value="desarrollo@sirium.com.mx"></div>
    <input type="password" id="pw" name="Passwd" autocomplete="current-password">
  </form>`;

beforeEach(() => {
  document.body.replaceChildren();
});

describe("the account a later step of a sign-in is for", () => {
  it("reads Google's hidden account box on the password step, never the password box", () => {
    page(GOOGLE_STEP_2);
    const reads = sealed("pw");
    expect(hintFor("pw")).toBe("desarrollo@sirium.com.mx");
    expect(reads).toEqual([]);
  });

  it("takes an account box of the document when the form has none, or a `type=hidden` one", () => {
    page(`<input type="hidden" name="username" id="user" value="  ana  ">
      <form><input type="password" id="pw" autocomplete="current-password"></form>`);
    expect(hintFor("pw")).toBe("ana");
    page(`<form><input type="hidden" name="identifier" value="ana@example.com"><input type="password" id="pw"></form>`);
    expect(hintFor("pw")).toBe("ana@example.com");
  });

  it("falls back to the chip's `data-identifier`, `data-email` or `data-account-id`", () => {
    for (const attr of ["data-identifier", "data-email", "data-account-id"]) {
      page(`<div ${attr}="ana@example.com"><span>Ana</span></div><form><input type="password" id="pw"></form>`);
      expect(hintFor("pw"), attr).toBe("ana@example.com");
    }
  });

  it("reads a chip's text only when it is just an email address", () => {
    page(`<div data-identifier="">  ana@example.com </div><form><input type="password" id="pw"></form>`);
    expect(hintFor("pw")).toBe("ana@example.com");
    page(`<div data-identifier="">Welcome back, Ana</div><form><input type="password" id="pw"></form>`);
    expect(hintFor("pw")).toBeUndefined();
  });

  it("works on a one-time code step too", () => {
    page(`<div data-email="ana@example.com"></div><form><input id="otp" autocomplete="one-time-code" inputmode="numeric"></form>`);
    expect(hintFor("otp")).toBe("ana@example.com");
  });

  it("gives none while a username box is in view: that box says the account", () => {
    page(`<div data-email="ana@example.com"></div>
      <form><input type="email" id="user" autocomplete="username" value="bob@example.com"><input type="password" id="pw"></form>`);
    expect(hintFor("pw")).toBeUndefined();
    // The same box hidden (a later step): it is the hint.
    expect(hintFor("pw", () => false)).toBe("bob@example.com");
  });

  it("gives none on any other field", () => {
    page(`<div data-email="ana@example.com"></div>
      <form><input type="text" id="user" autocomplete="username" hidden><input type="password" id="pw"></form>
      <form><input type="password" id="new" autocomplete="new-password"></form>`);
    expect(hintFor("user")).toBeUndefined();
    expect(hintFor("new")).toBeUndefined();
  });

  // Each box below says it holds the account (`name`), and only one guard
  // stands between it and a read: the chip must win, with no value read.
  it.each([
    ["a password box", `<input type="password" id="b1" name="identifier" autocomplete="username">`, ["b1"]],
    ["a read-only password box (not a field Klav fills)", `<input type="password" id="b1" name="identifier" autocomplete="username" readonly>`, ["b1"]],
    ["a box whose autocomplete says password («Show password»)", `<input type="hidden" id="b1" name="identifier" autocomplete="current-password">`, ["b1"]],
    ["a box whose label says password", `<input type="text" id="b1" name="username" placeholder="Contraseña">`, ["b1"]],
    ["a box whose label says code", `<input type="email" id="b1" name="email" aria-label="Verification code">`, ["b1"]],
    ["a box whose label says pwd", `<input type="text" id="b1" name="username" aria-label="Login pwd">`, ["b1"]],
  ])("never reads %s", (_, box, ids) => {
    page(`<div data-email="chip@example.com"></div><form><div hidden>${box}</div><input type="password" id="pw" autocomplete="current-password"></form>`);
    const reads = sealed("pw", ...ids);
    expect(hintFor("pw")).toBe("chip@example.com");
    expect(reads).toEqual([]);
  });

  it("never reads the boxes of a code split per digit, even named like the account", () => {
    const boxes = [1, 2, 3, 4, 5, 6].map((n) => `<input type="text" id="d${String(n)}" name="account" inputmode="numeric" maxlength="1">`).join("");
    page(`<div data-email="chip@example.com"></div><form>${boxes}</form>`);
    const reads = sealed("d1", "d2", "d3", "d4", "d5", "d6");
    expect(hintFor("d1")).toBe("chip@example.com");
    expect(reads).toEqual([]);
  });

  it("prefers an email address among the chips: a page's other `data-identifier` never hides the account's", () => {
    page(`<nav data-identifier="top-nav"></nav><div data-account-id="12345"></div><div data-email="ana@example.com"></div>
      <form><input type="password" id="pw"></form>`);
    expect(hintFor("pw")).toBe("ana@example.com");
    // A chip whose text is the address beats a value that is not one.
    page(`<nav data-identifier="top-nav"></nav><div data-identifier="">ana@example.com</div><form><input type="password" id="pw"></form>`);
    expect(hintFor("pw")).toBe("ana@example.com");
    // With no address anywhere, a username is still a hint.
    page(`<div data-identifier="ana_k"></div><form><input type="password" id="pw"></form>`);
    expect(hintFor("pw")).toBe("ana_k");
  });

  it("never reads a box of another form, nor one the person can type in outside the field's form", () => {
    page(`<form><input type="email" id="news" name="email" value="news@example.com"></form>
      <form><input type="hidden" id="other" name="identifier" value="other@example.com"></form>
      <input type="email" id="loose" name="email" value="loose@example.com">
      <form><input type="password" id="pw"></form>`);
    const reads = sealed("news", "other", "loose", "pw");
    expect(hintFor("pw", () => true)).toBeUndefined();
    expect(reads).toEqual([]);
    // One the person cannot type in, outside any form: the account.
    page(`<input type="email" name="identifier" value="ana@example.com" readonly><form><input type="password" id="pw"></form>`);
    expect(hintFor("pw", () => true)).toBe("ana@example.com");
  });

  it("drops what is too long to be an account, empty or has control characters", () => {
    page(`<div hidden><input type="email" name="identifier" value="${"a".repeat(250)}@x.io"></div>
      <div data-email="ana@example.com"></div><form><input type="password" id="pw"></form>`);
    expect(hintFor("pw")).toBe("ana@example.com");
    page(`<input type="hidden" name="username" value="   "><div data-identifier="ana&#10;bob"></div><form><input type="password" id="pw"></form>`);
    expect(hintFor("pw")).toBeUndefined();
  });
});
