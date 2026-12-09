// @vitest-environment jsdom
// «Nuevo elemento» in the popup: the `create` request for each kind, the
// active tab's site, the destination, the generator handing its password
// over, errors on their field, and every value gone when it is over.
import { afterEach, describe, expect, it } from "vitest";
import { forgetValues } from "../src/shared/messages";
import { DaemonError, type ItemSummary, type ProjectSummary, type Request } from "../src/shared/protocol";
import { type Draft, expiryValue, mountNewItem, type NewItemDeps, newItemRequest, siteOrigin, type TotpInfo } from "../src/ui/newitem";

const MARKER = "MARKER-new-item";

afterEach(() => {
  document.body.replaceChildren();
});

describe("the create request", () => {
  const draft = (over: Partial<Draft>): Draft => ({ title: "GitHub", ...over });

  it("sends a login's secret as secret and its site as an origin", () => {
    const item = newItemRequest("login", draft({ username: " ana ", password: MARKER, site: "github.com/login" }), "Personal\u0000Trabajo");
    expect(item).toEqual({
      kind: "login",
      title: "GitHub",
      vault: "Personal",
      project: "Trabajo",
      fields: [
        { name: "username", value: "ana", kind: "username", secret: false },
        { name: "password", value: MARKER, kind: "password", secret: true },
      ],
      urls: ["https://github.com"],
      tags: [],
    });
  });

  it("leaves empty values and the default destination out", () => {
    expect(newItemRequest("login", draft({ username: "", password: "", site: " " }))).toEqual({ kind: "login", title: "GitHub", fields: [], urls: [], tags: [] });
  });

  it("puts a note's text in notes", () => {
    const item = newItemRequest("note", draft({ title: "Wi-Fi", notes: MARKER }));
    expect(item.kind).toBe("note");
    expect(item.fields).toEqual([]);
    expect(item.notes).toBe(MARKER);
  });

  it("keeps a card's number and code secret and its expiry as YYYY-MM", () => {
    const item = newItemRequest("card", draft({ title: "Visa", cardholder: "Ana Pérez", number: "4111 1111 1111 1111", expiry: "7/29", cvv: "123" }));
    expect(item.fields).toEqual([
      { name: "cardholder", value: "Ana Pérez", kind: "text", secret: false },
      { name: "number", value: "4111111111111111", kind: "concealed", secret: true },
      { name: "expiry", value: "2029-07", kind: "month_year", secret: false },
      { name: "cvv", value: "123", kind: "concealed", secret: true },
    ]);
  });

  it("sends a one-time code key as a secret totp field", () => {
    expect(newItemRequest("totp", draft({ totp: ` ${MARKER} ` })).fields).toEqual([{ name: "totp", value: MARKER, kind: "totp", secret: true }]);
    expect(() => newItemRequest("totp", draft({ totp: "" }))).toThrow(expect.objectContaining({ field: "totp" }) as Error);
  });

  it("asks for a title", () => {
    expect(() => newItemRequest("note", { title: "  " })).toThrow(expect.objectContaining({ field: "title" }) as Error);
  });

  it("reads sites and expiry dates as people write them", () => {
    expect(siteOrigin("https://accounts.example.com/x?y")).toBe("https://accounts.example.com");
    expect(siteOrigin("localhost:8443")).toBe("https://localhost:8443");
    expect(siteOrigin("")).toBeUndefined();
    expect(() => siteOrigin("ftp://example.com")).toThrow();
    expect(() => siteOrigin("https://")).toThrow();
    expect(expiryValue("07/2031")).toBe("2031-07");
    expect(expiryValue("2031-07")).toBe("2031-07");
    expect(expiryValue("")).toBeUndefined();
    expect(() => expiryValue("13/29")).toThrow();
    expect(() => expiryValue("julio")).toThrow();
  });
});

describe("forgetting values", () => {
  it("empties a create's fields and notes once klavd answered", () => {
    const request: Request = { op: "create", item: newItemRequest("login", { title: "A", password: MARKER }) };
    request.item.notes = MARKER;
    const field = request.item.fields[0];
    forgetValues(request);
    expect(request.item.fields).toEqual([]);
    expect(field?.value).toBe("");
    expect(request.item.notes).toBe("");
    expect(JSON.stringify(request)).not.toContain(MARKER);
  });

  it("empties an edit's values and a recorded password", () => {
    const edit: Request = { op: "edit", query: "A", patch: { set: [{ name: "password", value: MARKER, secret: true }], remove: [], add_urls: [], add_tags: [] } };
    forgetValues(edit);
    expect(JSON.stringify(edit)).not.toContain(MARKER);
    const record: Request = { op: "generator_record", value: MARKER };
    forgetValues(record);
    expect(JSON.stringify(record)).not.toContain(MARKER);
  });
});

const summary = (title: string): ItemSummary => ({
  id: `id-${title}`,
  reference: `klav://Personal/General/${title}`,
  vault_id: "v",
  vault: "Personal",
  project_id: "p",
  project: "General",
  kind: "login",
  title,
  urls: [],
  tags: [],
  version: 1,
  updated_at: 0,
  trashed: false,
});

const projects: ProjectSummary[] = [
  { id: "p1", vault_id: "v", vault: "Personal", name: "General" },
  { id: "p2", vault_id: "v", vault: "Personal", name: "Trabajo" },
];

interface Harness {
  root: HTMLElement;
  sent: string[];
  created: ItemSummary[];
  stop: () => void;
  answer: (fn: (request: Request) => unknown) => void;
}

function mount(over: Partial<NewItemDeps> = {}, start?: "login" | "note" | "card" | "totp"): Harness {
  const root = document.createElement("div");
  document.body.append(root);
  const sent: string[] = [];
  const created: ItemSummary[] = [];
  let reply: (request: Request) => unknown = (r) => (r.op === "projects" ? projects : r.op === "create" ? summary(r.item.title) : null);
  const deps: NewItemDeps = {
    daemon: <T>(request: Request): Promise<T> => {
      // What the background would send to klavd, as it was sent.
      sent.push(JSON.stringify(request));
      return new Promise<T>((resolve) => {
        resolve(reply(request) as T);
      });
    },
    here: () => Promise.resolve("https://github.com/login"),
    fillableHost: (url) => Promise.resolve(new URL(url).host),
    checkTotp: (value): Promise<TotpInfo> =>
      value.startsWith("otpauth://") ? Promise.resolve({ issuer: "ACME", account: "ana", digits: 6, period: 30 }) : Promise.reject(new Error("invalid TOTP secret")),
    created: (item) => created.push(item),
    ...over,
  };
  const stop = mountNewItem(root, deps, start);
  return { root, sent, created, stop, answer: (fn) => (reply = fn) };
}

const settle = (): Promise<void> => new Promise((r) => setTimeout(r, 0));
const input = (root: HTMLElement, name: string): HTMLInputElement | HTMLTextAreaElement => {
  const el = root.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[name="${name}"]`);
  if (!el) throw new Error(`no ${name}`);
  return el;
};
const type = (root: HTMLElement, name: string, value: string): void => {
  const el = input(root, name);
  el.value = value;
  el.dispatchEvent(new Event("input"));
};
const submit = async (root: HTMLElement): Promise<void> => {
  root.querySelector("form")?.dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  await settle();
};
const kind = (root: HTMLElement, k: string): void => {
  root.querySelector<HTMLButtonElement>(`.new-kind[data-kind="${k}"]`)?.click();
};

describe("the view", () => {
  it("offers the four kinds, with the active tab's site and the destinations", async () => {
    const { root } = mount();
    await settle();
    await settle();
    const kinds = [...root.querySelectorAll<HTMLElement>(".new-kind")].map((b) => [b.dataset.kind, b.getAttribute("aria-checked")]);
    expect(kinds).toEqual([["login", "true"], ["note", "false"], ["card", "false"], ["totp", "false"]]);
    expect(input(root, "site").value).toBe("https://github.com");
    expect(input(root, "title").value).toBe("github.com");
    expect([...root.querySelectorAll("select option")].map((o) => o.textContent)).toEqual(["Personal / General", "Personal / Trabajo"]);
    const password = input(root, "password") as HTMLInputElement;
    expect(password.type).toBe("password");
    expect(password.autocomplete).toBe("new-password");
  });

  it("has no site on a page Klav does not fill", async () => {
    const { root } = mount({ here: () => Promise.resolve("chrome://settings"), fillableHost: () => Promise.resolve(undefined) });
    await settle();
    await settle();
    expect(input(root, "site").value).toBe("");
    expect(input(root, "title").value).toBe("");
  });

  it("creates a login, then forgets what was typed", async () => {
    const h = mount();
    await settle();
    await settle();
    type(h.root, "username", "ana");
    type(h.root, "password", MARKER);
    const where = h.root.querySelector<HTMLSelectElement>("select");
    if (where) where.value = "Personal\u0000Trabajo";
    // The value is a property, never in the page's HTML.
    expect(new XMLSerializer().serializeToString(h.root)).not.toContain(MARKER);
    await submit(h.root);
    const create = JSON.parse(h.sent.find((s) => s.includes('"create"')) ?? "{}") as { item: Record<string, unknown> };
    expect(create.item).toMatchObject({ kind: "login", title: "github.com", vault: "Personal", project: "Trabajo", urls: ["https://github.com"] });
    expect(h.created.map((i) => i.title)).toEqual(["github.com"]);
    expect(input(h.root, "password").value).toBe("");
    expect(input(h.root, "username").value).toBe("");
  });

  it("shows and hides the password", () => {
    const { root } = mount();
    const show = root.querySelector<HTMLButtonElement>('button[aria-label="Show Password"]');
    show?.click();
    expect((input(root, "password") as HTMLInputElement).type).toBe("text");
    expect(show?.getAttribute("aria-label")).toBe("Hide Password");
    show?.click();
    expect((input(root, "password") as HTMLInputElement).type).toBe("password");
  });

  it("takes the generator's password once it is kept", async () => {
    let use: ((v: string) => Promise<void>) | undefined;
    let host: string | undefined;
    const { root } = mount({
      generator: (h, u) => {
        host = h;
        use = u;
        return Promise.resolve(document.createElement("section"));
      },
    });
    await settle();
    await settle();
    const generate = root.querySelector<HTMLButtonElement>('button[aria-label="Generate a password"]');
    generate?.click();
    await settle();
    expect(host).toBe("github.com");
    expect(generate?.getAttribute("aria-expanded")).toBe("true");
    await use?.(MARKER);
    expect(input(root, "password").value).toBe(MARKER);
    expect(root.querySelector<HTMLElement>(".new-gen")?.hidden).toBe(true);
  });

  it("creates a note and a card", async () => {
    const h = mount({}, "note");
    type(h.root, "title", "Wi-Fi");
    type(h.root, "notes", MARKER);
    await submit(h.root);
    expect(h.sent.some((s) => s.includes('"kind":"note"') && s.includes(MARKER))).toBe(true);
    kind(h.root, "card");
    expect(h.root.querySelector('[name="notes"]')).toBeNull();
    type(h.root, "title", "Visa");
    type(h.root, "number", "4111 1111 1111 1111");
    type(h.root, "expiry", "99/99");
    await submit(h.root);
    expect(input(h.root, "expiry").getAttribute("aria-invalid")).toBe("true");
    expect(h.root.textContent).toContain("MM/YY");
    type(h.root, "expiry", "07/31");
    await submit(h.root);
    expect(h.sent.some((s) => s.includes('"kind":"card"') && s.includes('"2031-07"'))).toBe(true);
  });

  it("spaces a card's number, names its network and bank, and titles the card after them", async () => {
    const h = mount({}, "card");
    await settle();
    const number = input(h.root, "number") as HTMLInputElement;
    const meta = h.root.querySelector(".new-card-meta");
    // A bank's BIN alone names it (no whole number that could be someone's card).
    type(h.root, "number", "455502");
    expect(number.value).toBe("4555 02");
    expect(meta?.querySelector(".tag")?.textContent).toBe("BBVA · Visa");
    expect(input(h.root, "title").value).toBe("");
    type(h.root, "number", "4242424242424242");
    expect(number.value).toBe("4242 4242 4242 4242");
    expect(meta?.querySelector(".tag")?.textContent).toBe("Visa");
    expect(meta?.textContent).toContain("The number looks right.");
    expect(input(h.root, "title").value).toBe("Visa •••• 4242");
    expect((input(h.root, "cvv") as HTMLInputElement).placeholder).toBe("3 digits");
    // The number never leaves the form: not even as an attribute.
    expect(new XMLSerializer().serializeToString(h.root)).not.toContain("4242\"");
    expect(h.sent.some((s) => s.includes("4242"))).toBe(false);
    // Hidden like a password until «Show».
    expect(number.type).toBe("password");
    h.root.querySelector<HTMLButtonElement>('button[aria-label="Show Number"]')?.click();
    expect(number.type).toBe("text");

    type(h.root, "number", "3782 8224 6310 006");
    expect(number.value).toBe("3782 822463 10006");
    expect(meta?.querySelector(".tag")?.textContent).toBe("Amex");
    expect(meta?.querySelector(".notice")?.textContent).toContain("doesn’t pass the card check");
    expect(input(h.root, "title").value).toBe("Amex •••• 0006");
    expect((input(h.root, "cvv") as HTMLInputElement).placeholder).toBe("4 digits (front)");
    type(h.root, "cvv", "12a345");
    expect(input(h.root, "cvv").value).toBe("1234");

    // A title the person writes stays; a new number never cuts the code.
    type(h.root, "title", "Travel card");
    type(h.root, "number", "4242424242424242");
    expect(input(h.root, "title").value).toBe("Travel card");
    expect(input(h.root, "cvv").value).toBe("1234");
    expect(h.root.querySelector("#new-cvv")?.parentElement?.querySelector(".new-hint")?.textContent).toBe("Visa codes have 3 digits.");
    type(h.root, "cvv", "1234");
    expect(input(h.root, "cvv").value).toBe("123");
    expect(h.root.querySelector("#new-cvv")?.parentElement?.querySelector(".new-hint")?.textContent).toBe("");

    // A 16-digit Visa that fails waits until the person leaves the field, then is still saved, in digits.
    type(h.root, "number", "4242 4242 4242 4241");
    expect(meta?.querySelector(".notice")).toBeNull();
    number.dispatchEvent(new Event("blur"));
    expect(meta?.querySelector(".notice")?.textContent).toContain("doesn’t pass the card check");
    type(h.root, "expiry", "1231");
    expect(input(h.root, "expiry").value).toBe("12/31");
    await submit(h.root);
    const create = JSON.parse(h.sent.find((s) => s.includes('"create"')) ?? "{}") as { item: { fields: { name: string; value: string }[] } };
    expect(create.item.fields.find((f) => f.name === "number")?.value).toBe("4242424242424241");
    expect(create.item.fields.find((f) => f.name === "expiry")?.value).toBe("2031-12");
    expect(create.item.fields.find((f) => f.name === "cvv")?.value).toBe("123");
  });

  it("keeps the caret after the same digits, and deleting a space takes the digit before it", () => {
    // Every number keeps Stripe's test BIN (424242): the edits are past it.
    const h = mount({}, "card");
    const number = input(h.root, "number") as HTMLInputElement;
    type(h.root, "number", "4242424242424242");
    expect(number.value).toBe("4242 4242 4242 4242");
    // Backspace right after the second space: the browser drops the space.
    number.value = "4242 42424242 4242";
    number.setSelectionRange(9, 9);
    number.dispatchEvent(new InputEvent("input", { inputType: "deleteContentBackward" }));
    expect(number.value).toBe("4242 4244 2424 242");
    expect(number.selectionStart).toBe(8);
    // A digit typed in the middle keeps the caret after it.
    number.value = "4242 42424 2424 242";
    number.setSelectionRange(9, 9);
    number.dispatchEvent(new InputEvent("input", { inputType: "insertText", data: "2" }));
    expect(number.value).toBe("4242 4242 4242 4242");
    expect(number.selectionStart).toBe(9);
    // Delete right before a space: the digit after it goes.
    number.value = "4242 42424242 4242";
    number.setSelectionRange(9, 9);
    number.dispatchEvent(new InputEvent("input", { inputType: "deleteContentForward" }));
    expect(number.value).toBe("4242 4242 2424 242");
    expect(number.selectionStart).toBe(9);
  });

  it("edits the expiry's month in place: deleting its second digit never pads it", () => {
    const h = mount({}, "card");
    const expiry = input(h.root, "expiry") as HTMLInputElement;
    type(h.root, "expiry", "1228");
    expect(expiry.value).toBe("12/28");
    // Backspace with the caret after the 2.
    expiry.value = "1/28";
    expiry.setSelectionRange(1, 1);
    expiry.dispatchEvent(new InputEvent("input", { inputType: "deleteContentBackward" }));
    expect(expiry.value).toBe("1/28");
    expect(expiry.selectionStart).toBe(1);
    // A 1 typed there: November, not January of 2012.
    expiry.value = "11/28";
    expiry.setSelectionRange(2, 2);
    expiry.dispatchEvent(new InputEvent("input", { inputType: "insertText", data: "1" }));
    expect(expiry.value).toBe("11/28");
    expect(expiry.selectionStart).toBe(2);
    // Typed from empty, a month of one digit is still padded.
    for (const [keys, shown] of [[["1", "1/"], "01/"], [["4", "04//", "04/2", "04/28"], "04/28"]] as const) {
      type(h.root, "expiry", "");
      for (const text of keys) type(h.root, "expiry", text);
      expect(expiry.value, keys.join(" ")).toBe(shown);
    }
  });

  it("puts the expiry's slash in and takes it out, and says a month that doesn't exist", () => {
    const h = mount({}, "card");
    const expiry = input(h.root, "expiry") as HTMLInputElement;
    type(h.root, "expiry", "1");
    type(h.root, "expiry", "12");
    expect(expiry.value).toBe("12/");
    type(h.root, "expiry", "12");
    expect(expiry.value).toBe("1");
    type(h.root, "expiry", "13");
    expect(expiry.value).toBe("13/");
    expect(h.root.querySelector("#new-expiry")?.parentElement?.querySelector(".new-hint")?.textContent).toBe("The month goes from 01 to 12.");
    type(h.root, "expiry", "0120");
    expect(h.root.textContent).toContain("This card expired in 01/20.");
    // A four-digit year, or the year first, typed key by key.
    for (const keys of [["1", "12/", "12//", "12/2", "12/20", "12/202", "12/2028"], ["2", "20", "202", "2028", "2028-", "20281", "2028-12"]]) {
      type(h.root, "expiry", "");
      for (const text of keys) type(h.root, "expiry", text);
      expect(expiry.value, keys.join(" ")).toBe("12/28");
    }
  });

  it("offers the cardholder names of the person's cards and addresses", async () => {
    const view = (id: string, kind: string, fields: { name: string; value?: string; secret: boolean }[]) => ({ ...summary(id), id, kind, fields, has_notes: false, attachments: [], revealed: false });
    const h = mount();
    h.answer((r) => {
      if (r.op === "projects") return projects;
      if (r.op === "list") return [{ ...summary("Visa"), kind: "card" }, { ...summary("Casa"), id: "id-home", kind: "identity" }, { ...summary("GitHub"), id: "id-gh" }];
      if (r.op === "view" && r.query === "id-Visa") return view("id-Visa", "card", [{ name: "cardholder", value: "Ana López", secret: false }, { name: "number", secret: true }]);
      if (r.op === "view" && r.query === "id-home") return view("id-home", "identity", [{ name: "first_name", value: "Luis", secret: false }, { name: "last_name", value: "Pérez", secret: false }]);
      return null;
    });
    // Read once, when a card is first typed.
    kind(h.root, "card");
    kind(h.root, "note");
    kind(h.root, "card");
    expect(h.sent.filter((s) => s.includes('"list"'))).toHaveLength(1);
    await settle();
    await settle();
    const options = [...h.root.querySelectorAll<HTMLOptionElement>("#new-holders option")].map((o) => o.value);
    expect(options).toEqual(["Ana López", "Luis Pérez"]);
    expect(input(h.root, "cardholder").getAttribute("list")).toBe("new-holders");
    expect(h.sent.filter((s) => s.includes('"view"')).every((s) => s.includes('"reveal":false'))).toBe(true);
    expect(h.sent.some((s) => s.includes('"id-gh"'))).toBe(false);
  });

  it("checks a pasted key with klav-core and titles the item after its issuer", async () => {
    const h = mount({}, "totp");
    type(h.root, "totp", "nope");
    await settle();
    expect(h.root.querySelector(".new-hint")?.textContent).toContain("isn’t a one-time code key");
    type(h.root, "totp", "otpauth://totp/ACME:ana?secret=X");
    await settle();
    expect(h.root.querySelector(".new-hint")?.textContent).toBe("6 digits every 30 s · ACME · ana");
    expect(input(h.root, "title").value).toBe("ACME");
    await submit(h.root);
    expect(h.created.map((i) => i.title)).toEqual(["ACME"]);
  });

  it("says a title is taken on the title, and klavd's TOTP error on the key", async () => {
    const h = mount({}, "totp");
    h.answer((r) => {
      if (r.op === "projects") return projects;
      throw new DaemonError("invalid", "field \"totp\": not a valid TOTP secret");
    });
    type(h.root, "title", "A");
    type(h.root, "totp", "AAAA");
    await submit(h.root);
    expect(input(h.root, "totp").getAttribute("aria-invalid")).toBe("true");
    h.answer(() => {
      throw new DaemonError("invalid", "klav://Personal/General/A already exists (item x)");
    });
    await submit(h.root);
    expect(input(h.root, "title").getAttribute("aria-invalid")).toBe("true");
    expect(h.root.textContent).toContain("There’s already an item with that title");
    expect(h.created).toEqual([]);
  });

  it("clears every value when the view closes", () => {
    const h = mount();
    type(h.root, "password", MARKER);
    const password = input(h.root, "password");
    h.stop();
    expect(password.value).toBe("");
  });
});
