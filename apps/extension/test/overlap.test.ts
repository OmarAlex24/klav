// @vitest-environment jsdom
// Klav's passkey frame and the main content script's surfaces, both top
// right of the same page (npmjs.com: the password on one step, the security
// key on the next). The passkey bridge (`content/webauthn.ts`) and the main
// content script (`content/index.ts`) each draw in a host of their own and
// both hear `passkey_show` and `passkey_hide`: the main one makes way, so
// Klav never counts as covering its own passkey frame (T62), and a page's
// node still does.
import { afterAll, describe, expect, it, type MockInstance, vi } from "vitest";
import type { ToContent } from "../src/shared/messages";

type Listener = (message: ToContent, sender: { id: string }, reply: (r?: unknown) => void) => boolean | undefined;
const listeners: Listener[] = [];

const chrome = (globalThis as unknown as { chrome: Record<string, unknown> }).chrome;
Object.assign(chrome, {
  runtime: {
    id: "klav",
    getURL: (path: string) => `chrome-extension://klav/${path}`,
    // A login sent on the previous page waits to be saved.
    sendMessage: (message: { type: string }) => Promise.resolve({ ok: true, value: message.type === "save_pending" ? "save-1" : null }),
    onMessage: {
      addListener: (l: Listener) => {
        listeners.push(l);
      },
    },
  },
});

/** A message from the background to the top frame: every content script there hears it. */
function deliver(message: ToContent): unknown {
  let answer: unknown;
  for (const l of listeners) {
    l(message, { id: "klav" }, (r) => {
      answer ??= r;
    });
  }
  return answer;
}

// jsdom has no layout: frames lie where their inline style puts them.
HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
  const px = (v: string): number => Number.parseFloat(v) || 0;
  const width = px(this.style.width);
  const height = px(this.style.height);
  const left = px(this.style.left);
  const top = this.style.top !== "" ? px(this.style.top) : innerHeight - px(this.style.bottom) - height;
  return { left, top, width, height, right: left + width, bottom: top + height, x: left, y: top, toJSON: () => ({}) };
};
// …nor pseudo-elements (`html::after`).
const computed = window.getComputedStyle.bind(window);
window.getComputedStyle = (el: Element, pseudo?: string | null) =>
  pseudo ? ({ content: "none", position: "static" } as CSSStyleDeclaration) : computed(el);

/** Every element the content scripts make: their shadow roots are closed, so the test finds their frames here. */
let created: MockInstance<(tag: string) => HTMLElement>;

const hosts = (): Element[] => [...document.documentElement.children].filter((e) => e.localName === "klav-ui");
/** The pages of the frames Klav shows now. */
const shown = (): string[] =>
  created.mock.results
    .map((r) => r.value as unknown)
    .filter((el): el is HTMLIFrameElement => el instanceof HTMLIFrameElement && el.isConnected)
    .map((f) => new URL(f.src).pathname.slice(1))
    .sort();

async function settle(): Promise<void> {
  for (let i = 0; i < 10; i++) await Promise.resolve();
}

/** Loads both content scripts of the top frame, as the manifest does: the bridge from document_start, the main one at document_idle. */
async function load(): Promise<void> {
  vi.useFakeTimers();
  created = vi.spyOn(document, "createElement");
  await import("../src/content/webauthn");
  await import("../src/content/index");
  await settle();
}

afterAll(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("a passkey prompt right after a sign-in (npmjs.com)", () => {
  it("the save bar makes way for the passkey frame, which counts, and comes back after it", async () => {
    await load();
    // The next page: the save bar for the password just sent.
    expect(shown()).toEqual(["save.html"]);
    expect(hosts()).toHaveLength(1);
    // The page asks for its security key: Klav's passkey frame opens.
    deliver({ type: "passkey_show", id: "p1" });
    expect(shown()).toEqual(["passkey.html"]);
    expect(hosts()).toHaveLength(1);
    vi.advanceTimersByTime(450);
    expect(deliver({ type: "clear", surface: "passkey", id: "p1" })).toBe(true);

    // T62 as before: a page's own `klav-ui` after the frame's host covers it.
    const fake = document.createElement("klav-ui");
    fake.setAttribute("style", "position: fixed; inset: 0; pointer-events: none");
    document.documentElement.append(fake);
    await settle();
    expect(deliver({ type: "clear", surface: "passkey", id: "p1" })).toBe(false);
    fake.remove();
    await settle();
    vi.advanceTimersByTime(350);
    expect(deliver({ type: "clear", surface: "passkey", id: "p1" })).toBe(true);

    // Another save bar asked for meanwhile («Add this site») waits for the frame.
    deliver({ type: "show", surface: "save", id: "save-2" });
    expect(shown()).toEqual(["passkey.html"]);
    vi.advanceTimersByTime(150);
    expect(deliver({ type: "clear", surface: "passkey", id: "p1" })).toBe(true);

    // The frame closes: the bar shows again, alone, and counts after its own wait.
    deliver({ type: "passkey_hide", id: "p1" });
    expect(shown()).toEqual(["save.html"]);
    expect(hosts()).toHaveLength(1);
    expect(deliver({ type: "clear", surface: "save", id: "save-2" })).toBe(false);
    vi.advanceTimersByTime(450);
    expect(deliver({ type: "clear", surface: "save", id: "save-2" })).toBe(true);
  });
});
