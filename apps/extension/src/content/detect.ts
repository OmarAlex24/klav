/**
 * Form detection: which inputs of a page are a username, a password, a
 * one-time code, card fields or address fields. Pure functions over the
 * DOM (no layout), so they run the same in jsdom fixtures and in pages.
 * Visibility is checked separately, at fill time (`fill.ts`).
 */
import { type Group, HINT_MAX } from "../shared/messages";

export type { Group };

export type Role =
  | "username"
  | "current-password"
  | "new-password"
  | "otp"
  | "cc-name"
  | "cc-number"
  | "cc-exp"
  | "cc-exp-month"
  | "cc-exp-year"
  | "cc-csc"
  | "given-name"
  | "family-name"
  | "name"
  | "email"
  | "tel"
  | "address"
  | "city"
  | "region"
  | "postal-code"
  | "country";


export type FieldElement = HTMLInputElement | HTMLSelectElement;

export interface Field {
  el: FieldElement;
  role: Role;
}

export function groupOf(role: Role): Group {
  if (role === "username" || role === "current-password" || role === "new-password" || role === "otp") return "login";
  if (role.startsWith("cc-")) return "card";
  return "identity";
}

const TEXT_TYPES = new Set(["", "text", "email", "tel", "password", "number", "search", "url"]);

const AUTOCOMPLETE: Record<string, Role> = {
  username: "username",
  "current-password": "current-password",
  "new-password": "new-password",
  "one-time-code": "otp",
  "cc-name": "cc-name",
  "cc-number": "cc-number",
  "cc-exp": "cc-exp",
  "cc-exp-month": "cc-exp-month",
  "cc-exp-year": "cc-exp-year",
  "cc-csc": "cc-csc",
  "given-name": "given-name",
  "family-name": "family-name",
  name: "name",
  email: "email",
  tel: "tel",
  "tel-national": "tel",
  "street-address": "address",
  "address-line1": "address",
  "address-level2": "city",
  "address-level1": "region",
  "postal-code": "postal-code",
  country: "country",
  "country-name": "country",
};

/** Hints in English and Spanish, tried in this order (first match wins). */
const HINTS: [RegExp, Role][] = [
  [/(card.?holder|name.?on.?card|cc.?name|titular|nombre.?en.?la.?tarjeta)/, "cc-name"],
  [/(card.?num|cc.?num|credit.?card|n[uú]mero.?de.?(la.?)?tarjeta|tarjeta)/, "cc-number"],
  [/(\bcvv2?\b|\bcvc2?\b|\bcsc\b|\bcid\b|card.?(security|verification)|c[oó]digo.?de.?seguridad)/, "cc-csc"],
  // "MM/YY" in one box before the month-only and year-only patterns.
  [/(\bmm\s*\/?\s*(yy|aa)|month.?\/.?year|mes.?\/.?a[nñ]o)/, "cc-exp"],
  [/((exp|venc|caduc).*(month|mes|\bmm\b)|cc.?month|exp.?m\b)/, "cc-exp-month"],
  [/((exp|venc|caduc).*(year|a[nñ]o|\byy)|cc.?year|exp.?y\b)/, "cc-exp-year"],
  [/(expir|expiry|exp.?date|cc.?exp|vencimiento|caducidad|mm.?\/.?yy)/, "cc-exp"],
  [
    /(\botp\b|one.?time|\b2fa\b|\bmfa\b|totp|verification.?code|auth(entication|enticator)?.?code|(log|sign).?in.?code|two.?factor|security.?code|c[oó]digo.?de.?(verificaci[oó]n|acceso|un.?solo.?uso|seguridad))/,
    "otp",
  ],
  [/(user.?name|user.?id|\buser\b|\blogin\b|log.?in.?id|usuario|identifier|account.?name|nombre.?de.?usuario)/, "username"],
  [/(e.?mail|correo)/, "email"],
  [/(phone|\btel\b|tel[eé]fono|mobile|m[oó]vil|celular)/, "tel"],
  [/(first.?name|given.?name|fname|\bnombres?\b|primer.?nombre)/, "given-name"],
  [/(last.?name|family.?name|surname|lname|apellidos?)/, "family-name"],
  [/(full.?name|your.?name|nombre.?completo|^name$)/, "name"],
  [/(zip|postal|post.?code|c[oó]digo.?postal|\bcp\b)/, "postal-code"],
  [/(address|street|direcci[oó]n|\bcalle\b|domicilio)/, "address"],
  [/(\bcity\b|\btown\b|ciudad|localidad|municipio|poblaci[oó]n)/, "city"],
  [/(\bstate\b|province|region|\bestado\b|provincia|regi[oó]n)/, "region"],
  [/(country|\bpa[ií]s\b)/, "country"],
];

const NEW_PASSWORD = /(new|confirm|repeat|again|retype|create|sign.?up|register|nueva|confirma|repite|rep[ií]te|crear|registr)/;

/** Words only a one-time code uses (not «security code», which a card's CVV also is). */
const ONE_TIME_CODE = /(\botp\b|one.?time|\b2fa\b|\bmfa\b|totp|verification.?code|auth(entication|enticator)?.?code|(log|sign).?in.?code|two.?factor|c[oó]digo.?de.?(verificaci[oó]n|acceso|un.?solo.?uso))/;

/** Whether `el` says by itself that it takes a one-time code. */
function saysOneTimeCode(el: FieldElement): boolean {
  return fromAutocomplete(el) === "otp" || ONE_TIME_CODE.test(hintText(el));
}

/** Words of a box for a short code: with 4 to 8 characters (or digits only) it takes a one-time code. */
const CODE_WORD = /(code|c[oó]digo|\bpin\b|pin.?code|token|passcode|\bdigits?\b|d[ií]gitos?)/;

/** Short codes that are never a one-time code: postal, promo, invitation, country and card codes, searches. */
const NOT_OTP =
  /(zip|postal|post.?code|promo|coupon|cup[oó]n|discount|descuento|voucher|gift|regalo|referral|referido|invit|country|pa[ií]s|currency|moneda|area.?code|\bstate\b|\bcvv|\bcvc|\bcsc\b|card|tarjeta|search|buscar|b[uú]squeda)/;

/**
 * A page that asks for a code from an authenticator, a text or an e-mail,
 * in the words around a box that says nothing itself (`<p>`, `<h2>`, its
 * button): two-factor, verification, «6-digit».
 */
const ASKS_FOR_CODE =
  /(two.?factor|two.?step|2.?step|\b2fa\b|\bmfa\b|multi.?factor|authenticat|autenticaci[oó]n|autenticador|verif|one.?time|un solo uso|dos pasos|dos factores|doble factor|\b[4-8].?digit|\b(four|six|eight).?digit|\b[4-8] d[ií]gitos|(cuatro|seis|ocho) d[ií]gitos)/;

/** Text around a box that makes it something else than a one-time code. */
const NOT_OTP_TEXT = /(promo|coupon|cup[oó]n|discount|descuento|voucher|gift.?card|tarjeta regalo|referral|invit|zip|postal|\bcvv|\bcvc|card.?number|n[uú]mero de (la )?tarjeta)/;

/** Input types a code is typed into (a `tel` or `number` box gives a digit keyboard). */
const CODE_TYPES = new Set(["", "text", "tel", "number"]);

/** `\d{6}`, `[0-9]{4,8}`, `[0-9]*`: a pattern that takes only digits, 4 to 8 when it counts them. */
const DIGITS_PATTERN = /^\^?(\\d|\[0-9\])(\{[4-8](,[4-8])?\}|\*|\+)?\$?$/;

/** A short box (4 to 8 characters, or digits only) whose own words say it takes a code. */
function codeBox(el: FieldElement, type: string, hints: string): boolean {
  if (!(el instanceof HTMLInputElement) || !CODE_TYPES.has(type)) return false;
  const short = (el.maxLength >= 4 && el.maxLength <= 8) || DIGITS_PATTERN.test(el.pattern);
  return short && !NOT_OTP.test(hints) && (ONE_TIME_CODE.test(hints) || CODE_WORD.test(hints));
}

/** Levels Klav climbs from a box to read the words that ask for it, and the most text that still is a prompt. */
const PROMPT_LEVELS = 5;
const PROMPT_MAX = 1_200;

/**
 * The words around `own` (one box, or the boxes of a split code): the
 * text of its nearest containers that hold no other field, up to a few
 * levels and a short paragraph's length, plus the boxes' own labels.
 */
function promptAround(start: Element, own: FieldElement[]): string {
  let text = "";
  let node: Element | null = start;
  for (let level = 0; node && level < PROMPT_LEVELS; level++, node = node.parentElement) {
    if (candidates(node).some((el) => !own.includes(el))) break;
    const words = node.textContent;
    if (words.length > PROMPT_MAX) break;
    text = words;
    if (node instanceof HTMLFormElement) break;
  }
  return `${text} ${own.map(hintText).join(" ")}`.toLowerCase();
}

/**
 * 4 to 8 boxes of one character with nothing numeric about them (React
 * OTP inputs, `type="text" maxlength="1"`): a split code only when the
 * smallest element holding them holds no other field and its words ask
 * for a code.
 */
function splitCodeBoxes(boxes: FieldElement[]): FieldElement[] {
  const first = boxes[0];
  const last = boxes[boxes.length - 1];
  if (boxes.length < 4 || boxes.length > 8 || !first || !last) return [];
  let holder = first.parentElement;
  while (holder && !holder.contains(last)) holder = holder.parentElement;
  if (!holder) return [];
  const text = promptAround(holder, boxes);
  return (CODE_WORD.test(text) || ASKS_FOR_CODE.test(text)) && !NOT_OTP_TEXT.test(text) ? boxes : [];
}

/** Phone words: a `tel` box that has them is a phone number, never a code. */
const PHONE_WORD = /(phone|\btel\b|tel[eé]fono|mobile|m[oó]vil|celular|number|n[uú]mero)/;

/**
 * A box that says nothing (`type="text"`, no label, a React form), alone
 * in a container whose words ask for a two-factor or verification code
 * (app.northflank.com's sign-in code). Never a search box, nor a phone
 * box that says it is one.
 */
function asksForCode(f: { el: FieldElement; role: Role | undefined }): boolean {
  const el = f.el;
  if (!(el instanceof HTMLInputElement) || !CODE_TYPES.has(el.type.toLowerCase())) return false;
  if (el.hasAttribute("list") || el.getAttribute("role") === "combobox") return false;
  const hints = hintText(el);
  if (f.role === "tel" ? PHONE_WORD.test(hints) : f.role !== undefined) return false;
  if (NOT_OTP.test(hints) || (el.maxLength >= 0 && (el.maxLength < 4 || el.maxLength > 12))) return false;
  const text = promptAround(el.parentElement ?? el, [el]);
  return CODE_WORD.test(text) && ASKS_FOR_CODE.test(text) && !NOT_OTP_TEXT.test(text);
}

/** Whether `el` could take a typed value at all. */
export function isCandidate(el: Element): el is FieldElement {
  if (el instanceof HTMLSelectElement) return !el.disabled;
  if (!(el instanceof HTMLInputElement)) return false;
  if (el.disabled || el.readOnly) return false;
  return TEXT_TYPES.has(el.type.toLowerCase());
}

/** The text a person sees next to a field: its labels and placeholders. */
export function hintText(el: FieldElement): string {
  const parts: (string | null | undefined)[] = [el.name, el.id, el.getAttribute("placeholder"), el.getAttribute("aria-label"), el.getAttribute("data-testid")];
  for (const label of el.labels ?? []) parts.push(label.textContent);
  const labelledBy = el.getAttribute("aria-labelledby");
  if (labelledBy) {
    const root = el.getRootNode() as Document | ShadowRoot;
    for (const id of labelledBy.split(/\s+/)) parts.push(root.getElementById(id)?.textContent);
  }
  return parts
    .filter((p): p is string => typeof p === "string" && p.length > 0)
    .join(" ")
    .toLowerCase()
    .replace(/[_\-[\]]+/g, " ");
}

function fromAutocomplete(el: FieldElement): Role | undefined {
  const tokens = (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  for (let i = tokens.length - 1; i >= 0; i--) {
    const role = AUTOCOMPLETE[tokens[i] ?? ""];
    if (role) return role;
  }
  return undefined;
}

/** The role of one field by itself (before looking at its form). */
export function classify(el: FieldElement): Role | undefined {
  const auto = fromAutocomplete(el);
  const type = el instanceof HTMLInputElement ? el.type.toLowerCase() : "select";
  const hints = hintText(el);
  if (type === "password") {
    if (auto === "current-password" || auto === "new-password" || auto === "otp" || auto === "cc-csc") return auto;
    if (/(\bcvv|\bcvc|\bcsc\b)/.test(hints)) return "cc-csc";
    if (/(\botp\b|one.?time|\b2fa\b|totp|verification.?code|c[oó]digo.?de.?verificaci[oó]n)/.test(hints)) return "otp";
    return NEW_PASSWORD.test(hints) ? "new-password" : "current-password";
  }
  if (auto) return auto;
  if (type === "email") return "email";
  // A short code box with a digit keyboard (`type="tel" maxlength="6"`).
  const code = codeBox(el, type, hints);
  if (type === "tel") return code ? "otp" : "tel";
  for (const [pattern, role] of HINTS) {
    if (!pattern.test(hints)) continue;
    // «The code we e-mailed you»: a short box for a code, not the address.
    return code && groupOf(role) === "identity" ? "otp" : role;
  }
  return code ? "otp" : undefined;
}

/** The form a field belongs to, across open shadow roots; else its document. */
export function scopeOf(el: Element): Element | Document {
  let node: Node = el;
  for (;;) {
    const form = node instanceof Element ? node.closest("form") : null;
    if (form) return form;
    const root = node.getRootNode();
    if (root instanceof ShadowRoot) {
      node = root.host;
      continue;
    }
    return root instanceof Document ? root : el.ownerDocument;
  }
}

/** Every candidate field under `root`, in document order, through open shadow roots. */
export function candidates(root: ParentNode): FieldElement[] {
  const out: FieldElement[] = [];
  const walk = (node: ParentNode): void => {
    for (const el of node.querySelectorAll("*")) {
      if (isCandidate(el)) out.push(el);
      if (el.shadowRoot) walk(el.shadowRoot);
    }
  };
  walk(root);
  return out;
}

/**
 * The classified fields of one scope (a form, or a document without one).
 * Context fixes what a field cannot say alone: next to a password, an
 * e-mail or an unnamed text box before it is the username.
 */
export function fieldsOf(scope: ParentNode): Field[] {
  const elements = candidates(scope).filter((el) => {
    // A form inside a formless document belongs to that form's scope.
    if (scope instanceof Document) return scopeOf(el) === scope;
    return true;
  });
  const fields = elements.map((el) => ({ el, role: classify(el) }));
  const firstPassword = fields.findIndex((f) => f.role === "current-password" || f.role === "new-password");
  const hasUsername = fields.some((f) => f.role === "username");
  const out: Field[] = [];
  fields.forEach((f, i) => {
    let role = f.role;
    if (firstPassword >= 0 && i < firstPassword && !hasUsername && f.el instanceof HTMLInputElement) {
      // The text or e-mail box right before the password.
      const isLast = !fields.slice(i + 1, firstPassword).some((g) => g.el instanceof HTMLInputElement && (g.role === undefined || g.role === "email" || g.role === "tel"));
      if (isLast && (role === undefined || role === "email" || role === "tel")) role = "username";
    }
    if (role === "email" && firstPassword >= 0 && !hasUsername && out.every((o) => o.role !== "username")) role = "username";
    if (role) out.push({ el: f.el, role });
  });
  // A one-time code split in one box per digit (4 to 8 boxes of one
  // character): numeric boxes, or text boxes alone in a container that asks
  // for a code. A `tel` box of one character is never a phone number.
  const oneChar = fields
    .filter((f) => (f.role === undefined || f.role === "otp" || f.role === "tel") && f.el instanceof HTMLInputElement && f.el.maxLength === 1 && CODE_TYPES.has(f.el.type))
    .map((f) => f.el as HTMLInputElement);
  const numeric = oneChar.filter((el) => el.inputMode === "numeric" || el.type === "tel" || el.type === "number" || /\d/.test(el.pattern) || el.autocomplete === "one-time-code");
  const digitBoxes: FieldElement[] = numeric.length >= 4 && numeric.length <= 8 ? numeric : splitCodeBoxes(oneChar);
  // A lone box that says nothing, under words that ask for a two-factor code.
  const lone = firstPassword < 0 && !out.some((f) => groupOf(f.role) === "card") ? fields.filter((f) => !digitBoxes.includes(f.el) && asksForCode(f)).map((f) => f.el) : [];
  let added = false;
  for (const el of [...digitBoxes, ...lone]) {
    const known = out.find((o) => o.el === el);
    if (known) known.role = "otp";
    else {
      out.push({ el, role: "otp" });
      added = true;
    }
  }
  if (added) out.sort((a, b) => (a.el.compareDocumentPosition(b.el) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1));
  // Next to card fields, a "security code" is the card's: only an ambiguous
  // one, in the card number's own form. A box that says it is a one-time
  // code (`one-time-code`, «verification code», one box per digit) keeps
  // that role: the CVV never goes into it.
  const number = out.find((f) => f.role === "cc-number");
  if (number) {
    for (const f of out) {
      if (f.role === "otp" && f.el.form === number.el.form && !digitBoxes.includes(f.el) && !saysOneTimeCode(f.el)) f.role = "cc-csc";
    }
  }
  // A sign-in step that asks only for the account ("username first").
  const only = out.length === 1 ? out[0] : undefined;
  if (firstPassword < 0 && only?.role === "email" && scope instanceof HTMLFormElement) {
    const signIn = /(identifier|login|log.?in|sign.?in|session|user|account|cuenta|iniciar|acceder|entrar)/;
    const formHints = `${scope.id} ${scope.getAttribute("action") ?? ""} ${scope.getAttribute("name") ?? ""}`.toLowerCase();
    if (signIn.test(hintText(only.el)) || signIn.test(formHints)) only.role = "username";
  }
  return out;
}

/** The groups a focused field should offer. */
export function groupsFor(field: Field, all: Field[]): Group[] {
  const group = groupOf(field.role);
  if (group !== "identity") return [group];
  // An e-mail in a form with a password is a username (handled above); an
  // identity form with card fields offers both.
  const groups = new Set<Group>(all.map((f) => groupOf(f.role)));
  return groups.has("card") ? ["identity", "card"] : ["identity"];
}

/**
 * Whether a focused field takes an email address on its own (ADR 0025 §6):
 * a username or e-mail box in a form without a password box (a step that
 * asks only for the account), or one that says it wants an e-mail
 * (`type=email`, `autocomplete=email`). Klav offers the saved addresses
 * there, and types only the one the person picks.
 */
export function takesEmail(field: Field, all: Field[]): boolean {
  if (field.role !== "username" && field.role !== "email") return false;
  const el = field.el;
  const tokens = (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  const saysEmail = (el instanceof HTMLInputElement && el.type === "email") || tokens.includes("email");
  return saysEmail || !all.some((f) => f.role === "current-password" || f.role === "new-password");
}

/** `name` or `id` of a box that holds the account on a later step (Google's `identifier`). */
const ACCOUNT_NAME = /^(identifier|username|user_?name|login|email|e-?mail|account|loginfmt)$/i;
/** Words of a box that holds a secret, whatever its type says («Show password» makes it `type=text`). */
const SECRET_WORDS = /(pass|pwd|contrase|clave|\bpin\b|secret|one.?time|\botp\b|code|c[oó]digo)/;
const SECRET_AUTOCOMPLETE = new Set(["current-password", "new-password", "one-time-code"]);
/** Elements of an account chip (the account a later step is for, shown above the password box). */
const CHIP = "[data-identifier], [data-email], [data-account-id]";
const CHIP_ATTRIBUTES = ["data-email", "data-identifier", "data-account-id"];
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function isEmail(value: string | undefined): value is string {
  return value !== undefined && EMAIL.test(value);
}

/** A page's text as an account hint: trimmed, 1 to HINT_MAX characters, no control characters. */
function cleanHint(text: string | null | undefined): string | undefined {
  const value = text?.trim() ?? "";
  return value.length > 0 && value.length <= HINT_MAX && !/\p{Cc}/u.test(value) ? value : undefined;
}

/**
 * Whether `el` is a box that holds the account, never a secret: not a
 * password box, nothing that says it takes a password or a code (by its
 * `autocomplete`, name, label or role), and something that says it holds
 * the account (`autocomplete="username"` or `email`, `type="email"`, or a
 * `name`/`id` such as `identifier`).
 */
function holdsAccount(el: HTMLInputElement, secret: ReadonlySet<Element>): boolean {
  const type = el.type.toLowerCase();
  if (type !== "" && type !== "text" && type !== "email" && type !== "hidden") return false;
  if (secret.has(el)) return false;
  const tokens = (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  if (tokens.some((t) => SECRET_AUTOCOMPLETE.has(t))) return false;
  if (SECRET_WORDS.test(hintText(el))) return false;
  return tokens.includes("username") || tokens.includes("email") || type === "email" || ACCOUNT_NAME.test(el.name) || ACCOUNT_NAME.test(el.id);
}

/**
 * The account a later step of a sign-in is for, when the page shows no
 * username box any more: Google's password step has the address in a chip
 * and in a hidden `<input type="email" autocomplete="username">`. The menu
 * lists that account's logins first (`ui/menu.ts`); nothing is filled
 * because of it.
 *
 * Only on a password or one-time code field, and only when no username box
 * is in view (that box says the account itself). Read from an account box
 * of the field's form, then from one outside any form that the person
 * cannot type in (hidden or read-only: a box in view, or of another form,
 * is for something else). `holdsAccount` keeps out any password box and any
 * box that says it holds a password or a code, whose value is never read.
 * Else from the account chips: an email address in their `data-email`,
 * `data-identifier` or `data-account-id` first (a page's `<nav
 * data-identifier="top-nav">` must not hide the account's chip), then a
 * chip whose text is just an email address, then any other of those values.
 * `visible` is `fill.ts`'s `isVisible` (layout; jsdom tests pass their own).
 */
export function accountHint(field: Field, all: Field[], visible: (el: FieldElement) => boolean): string | undefined {
  if (field.role !== "current-password" && field.role !== "otp") return undefined;
  if (all.some((f) => f.el !== field.el && (f.role === "username" || f.role === "email") && visible(f.el))) return undefined;
  // The boxes this form already knows hold a secret (a code split per digit, a box that only says «password»).
  const secret = new Set<Element>([field.el, ...all.filter((f) => f.role !== "username" && f.role !== "email").map((f) => f.el)]);
  const doc = field.el.ownerDocument;
  const scope = scopeOf(field.el);
  for (const root of scope === doc ? [doc] : [scope, doc]) {
    for (const el of root.querySelectorAll("input")) {
      // The rest of the document: no box of a form, nor one the person can type in.
      if (root === doc && (scopeOf(el) !== doc || (!el.readOnly && el.type !== "hidden" && visible(el)))) continue;
      if (!holdsAccount(el, secret)) continue;
      const hint = cleanHint(el.value);
      if (hint) return hint;
    }
  }
  const chips = [...doc.querySelectorAll(CHIP)];
  const said = chips.flatMap((chip) => CHIP_ATTRIBUTES.map((name) => cleanHint(chip.getAttribute(name)))).filter((v) => v !== undefined);
  return said.find(isEmail) ?? chips.map((chip) => cleanHint(chip.textContent)).find(isEmail) ?? said[0];
}

/** The deepest focused element, through open shadow roots. */
export function deepActiveElement(doc: Document): Element | null {
  let active = doc.activeElement;
  while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
  return active;
}
