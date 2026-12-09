/**
 * A card typed by hand in «Nuevo elemento»: the number spaced as it is
 * printed, its network and bank from its first digits, the Luhn check, the
 * expiry as `MM/YY` (klav-core keeps `YYYY-MM`) and the verification
 * code's length. The same rules as the apps' `CardEntry.swift`, from the
 * same table (`assets/card-issuers/card-issuers.json`, bundled at build
 * time without its `about`). All of it offline: no digit of a card is ever
 * sent anywhere.
 */
import { issuers, networks } from "../../../../assets/card-issuers/card-issuers.json";

export interface CardNetwork {
  id: string;
  /** «American Express». */
  name: string;
  /** «Amex»: on the tag and in the title. */
  short: string;
  prefixes: string[];
  lengths: number[];
  /** The verification code's digits. */
  cvv: number;
  /** Whether its numbers always pass the Luhn check (UnionPay's don't). */
  luhn: boolean;
  /** How a number of a given length is spaced (`"15": [4, 6, 5]`); groups of four otherwise. */
  groups?: Partial<Record<string, number[]>>;
}

export interface CardTable {
  networks: CardNetwork[];
  issuers: { name: string; prefixes: string[] }[];
}

export const CARD_TABLE: CardTable = { networks, issuers };

/** What the first digits say. */
export interface Detected {
  network?: CardNetwork;
  bank?: string;
}

/** No card number is longer (ISO/IEC 7812). */
const LONGEST = 19;

/** The digits of what was typed, nothing else. */
export function cardDigits(text: string): string {
  return text.replace(/\D+/g, "");
}

/** Whether `digits` start with `prefix`: a run of digits («4») or a range of runs of one length («2221-2720»). */
export function prefixMatches(prefix: string, digits: string): boolean {
  const [low = "", high = low] = prefix.split("-", 2);
  if (low === "" || digits.length < low.length) return false;
  const head = digits.slice(0, low.length);
  return low <= head && head <= high;
}

/** The longest of `prefixes` that `digits` start with, as its length (Carnet's 627535 over UnionPay's 62). */
function longest(prefixes: string[], digits: string): number {
  return Math.max(0, ...prefixes.filter((p) => prefixMatches(p, digits)).map((p) => (p.split("-")[0] ?? "").length));
}

function best<T extends { prefixes: string[] }>(list: T[], digits: string): T | undefined {
  let found: T | undefined;
  let size = 0;
  for (const entry of list) {
    const n = longest(entry.prefixes, digits);
    if (n > size) {
      found = entry;
      size = n;
    }
  }
  return found;
}

/** The network and the bank of a number, from its first digits. */
export function detectCard(number: string, from: CardTable = CARD_TABLE): Detected {
  const digits = cardDigits(number);
  if (digits === "") return {};
  const network = best(from.networks, digits);
  if (!network) return {};
  const bank = best(from.issuers, digits)?.name;
  return bank ? { network, bank } : { network };
}

/** «BBVA · Visa», «Amex»: the tag under the number. */
export function cardLabel(found: Detected): string | undefined {
  if (!found.network) return undefined;
  return [found.bank, found.network.short].filter(Boolean).join(" · ");
}

/**
 * How a number of `count` digits is spaced: its network's spacing for that
 * length (a 14-digit Diners Club is 4-6-4, a 16-digit one 4-4-4-4), or, for
 * a network with a single length, that length's spacing while it is typed;
 * empty is groups of four.
 */
export function cardGroups(network: CardNetwork | undefined, count: number): number[] {
  const groups = network?.groups;
  if (!network || !groups) return [];
  const only = network.lengths.length === 1 ? groups[String(network.lengths[0])] : undefined;
  return groups[String(count)] ?? only ?? [];
}

/**
 * `4242424242424242` → `4242 4242 4242 4242`; American Express as it is
 * printed, `3782 822463 10005`. Digits past the network's longest number
 * are dropped. Never a space after the last group, so deleting goes back
 * over the spaces as if they weren't there.
 */
export function formatCardNumber(text: string, from: CardTable = CARD_TABLE): string {
  const network = detectCard(text, from).network;
  const digits = cardDigits(text).slice(0, network ? Math.max(...network.lengths) : LONGEST);
  const sizes = cardGroups(network, digits.length);
  let out = "";
  let group = 0;
  let inGroup = 0;
  for (const digit of digits) {
    if (inGroup === (sizes[group] ?? 4)) {
      out += " ";
      group += 1;
      inGroup = 0;
    }
    out += digit;
    inGroup += 1;
  }
  return out;
}

/** The Luhn check (ISO/IEC 7812-1) every card number but UnionPay's passes. */
export function luhn(digits: string): boolean {
  if (!/^\d+$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

/**
 * What the form says under a number of one of its network's lengths (16
 * or 19 when the network is unknown): it passes the Luhn check, or it
 * fails it once the number can't grow any more (the network's longest
 * length) or the person left the field (`finished`). A Visa of 13 or 16
 * digits that fails it may still be a 19-digit one being typed, so nothing
 * is said yet.
 */
export function cardCheck(number: string, finished = false, from: CardTable = CARD_TABLE): "valid" | "fails" | undefined {
  const digits = cardDigits(number);
  const network = detectCard(digits, from).network;
  const lengths = network?.lengths ?? [16, 19];
  if (!lengths.includes(digits.length)) return undefined;
  if (luhn(digits)) return "valid";
  if (network?.luhn === false) return undefined;
  return finished || digits.length === Math.max(...lengths) ? "fails" : undefined;
}

/**
 * «BBVA Visa •••• 4242», «Amex •••• 1005», «Visa •••• 4242»: the title a
 * new card suggests until the person writes one; undefined until the
 * number has its network's shortest length. `unknown` titles a number of
 * no network Klav knows. A title is overview metadata (the threat model's
 * A6): any agent with `list` sees it, these four digits included. They are
 * there for usability, approved by Omar on 2026-12-08; the threat model's
 * residual risk 146 says so (A6, T20).
 */
export function cardTitle(number: string, unknown: (last4: string) => string, from: CardTable = CARD_TABLE): string | undefined {
  const digits = cardDigits(number);
  const found = detectCard(digits, from);
  if (digits.length < (found.network ? Math.min(...found.network.lengths) : 12)) return undefined;
  const last = digits.slice(-4);
  if (!found.network) return unknown(last);
  return [found.bank, found.network.short, `•••• ${last}`].filter(Boolean).join(" ");
}

/**
 * A month and a year as people write them: `MM/YY`, `MM/YYYY` (a year of
 * 2000–2099, as cards print it), `M/YY` or klav-core's `YYYY-MM` (any
 * four-digit year, as an expiry stored by an import). One separator, never
 * two in a row.
 */
export function parseExpiry(text: string): { year: number; month: number } | undefined {
  const trimmed = text.replace(/\s+/g, "");
  const iso = /^(\d{4})[-/.](\d{2})$/.exec(trimmed);
  const printed = /^(\d{1,2})[-/.](\d{2}|20\d{2})$/.exec(trimmed);
  let year: number;
  let month: number;
  if (iso) {
    year = Number(iso[1]);
    month = Number(iso[2]);
  } else if (printed) {
    month = Number(printed[1]);
    year = 2000 + (Number(printed[2]) % 100);
  } else {
    return undefined;
  }
  return month >= 1 && month <= 12 ? { year, month } : undefined;
}

const two = (n: number): string => String(n).padStart(2, "0");
const shown = (parsed: { year: number; month: number }): string => `${two(parsed.month)}/${two(parsed.year % 100)}`;

/** Whether the expiry field holds a year typed first (`2028-12`): no slash, and a 2 then a 0, which can't start a month. */
export function isYearFirst(text: string): boolean {
  return !text.includes("/") && cardDigits(text).startsWith("20");
}

/**
 * What the expiry field shows as the person types. Digits only, the slash
 * after the month (`1228` → `12/28`), a month on its own when its first
 * digit can't start two (`4` → `04/`, `2` then `8` → `02/8`), and a
 * four-digit year as its last two (`12/2028` → `12/28`). A year typed first
 * shows as typed (`2028-1`) until its month is complete, then as `MM/YY`.
 * `previous` is what the field showed before the keystroke: deleting the
 * slash takes the month's last digit with it, and a month of one digit
 * before the slash is padded when the text grows (`1/` → `01/`) and kept
 * as it is otherwise, so deleting the 2 of `12/28` in place leaves `1/28`
 * and the next 1 makes `11/28`. A pasted `12/2028` or `2028-12` becomes
 * `12/28`.
 */
export function formatExpiry(text: string, previous = ""): string {
  const trimmed = text.trim();
  if (/[/.-]/.test(trimmed) && cardDigits(trimmed).length > 4) {
    const parsed = parseExpiry(trimmed);
    if (parsed) return shown(parsed);
  }
  let digits = cardDigits(text);
  const oneDigitMonth = /^[1-9][/.-]/.test(trimmed);
  if (previous.endsWith("/") && text === previous.slice(0, -1)) digits = digits.slice(0, -1);
  else if (oneDigitMonth && text.length > previous.length) digits = `0${digits}`; // «1/28»: January
  // Shorter, or the same: deleting the 2 of `12/28` leaves `1/28` for the month's next digit.
  else if (oneDigitMonth) return `${digits.slice(0, 1)}/${shortYear(digits.slice(1))}`;
  // A year first: no slash yet, or one typed after the year (`2028/`).
  if (digits.startsWith("20") && (!trimmed.includes("/") || isYearFirst(previous))) {
    const year = digits.slice(0, 6);
    const month = Number(year.slice(4));
    if (year.length === 6 && month >= 1 && month <= 12) return `${year.slice(4)}/${year.slice(2, 4)}`;
    return year.length <= 4 ? year : `${year.slice(0, 4)}-${year.slice(4)}`;
  }
  // Only as typed: a pasted `99/99` or `2812` stays what it says.
  const first = Number(digits[0] ?? "0");
  if ((first >= 3 && digits.length === 1) || (first === 2 && digits.length === 2 && !trimmed.includes("/"))) digits = `0${digits}`;
  if (digits.length < 2) return digits;
  return `${digits.slice(0, 2)}/${shortYear(digits.slice(2))}`;
}

/** The year after the month: two digits, or four while they start with 20 (`12/202`), shown as their last two once complete. */
function shortYear(rest: string): string {
  const year = rest.slice(0, rest.startsWith("20") ? 4 : 2);
  return year.length === 4 ? year.slice(2) : year;
}

/** `12/28` → `2028-12`, as klav-core keeps it; empty stays empty, and undefined when it isn't a month and a year. */
export function storedExpiry(text: string): string | undefined {
  if (text.trim() === "") return "";
  const parsed = parseExpiry(text);
  return parsed ? `${String(parsed.year).padStart(4, "0")}-${two(parsed.month)}` : undefined;
}

/**
 * What the form says under the expiry: a month that doesn't exist, or a
 * card that expired (said gently, never refused). A card is good until the
 * end of its month.
 */
export function expiryState(text: string, now: Date = new Date()): "month" | "expired" | undefined {
  const digits = cardDigits(text);
  const badMonth = (mm: string): boolean => Number(mm) < 1 || Number(mm) > 12;
  if (isYearFirst(text)) return digits.length >= 6 && badMonth(digits.slice(4, 6)) ? "month" : undefined;
  if (digits.length >= 2 && badMonth(digits.slice(0, 2))) return "month";
  const parsed = parseExpiry(text);
  if (!parsed) return undefined;
  return parsed.year * 12 + parsed.month < now.getFullYear() * 12 + now.getMonth() + 1 ? "expired" : undefined;
}

/**
 * The verification code's digits as it is typed: four for American
 * Express, three for the other networks Klav knows, up to four while the
 * number doesn't say. A code already typed is never cut when the number
 * changes: `cvvTooLong` says so instead.
 */
export function cvvLength(number: string, from: CardTable = CARD_TABLE): number {
  return detectCard(number, from).network?.cvv ?? 4;
}

/** The network of a code longer than its codes (four digits typed while the number looked like an American Express, then a Visa). */
export function cvvTooLong(cvv: string, number: string, from: CardTable = CARD_TABLE): CardNetwork | undefined {
  const network = detectCard(number, from).network;
  return network && cardDigits(cvv).length > network.cvv ? network : undefined;
}

/**
 * Where the caret goes once a value is reformatted: after the same number
 * of digits as before it, so typing or deleting in the middle of a number
 * doesn't throw it to the end.
 */
export function caretAfterDigits(formatted: string, digitsBefore: number): number {
  if (digitsBefore <= 0) return 0;
  let seen = 0;
  for (let i = 0; i < formatted.length; i++) {
    if (/\d/.test(formatted[i] ?? "")) seen += 1;
    if (seen === digitsBefore) return i + 1;
  }
  return formatted.length;
}

/** The plain fields of a card or an address, as klavd's `view` gives them without `reveal`. */
export interface PlainItem {
  kind: string;
  fields: { name: string; secret: boolean; value?: string }[];
}

/** The names already on the person's cards and addresses, for the cardholder field: plain values only, never a card's number or code. */
export function holderNames(items: PlainItem[]): string[] {
  const seen = new Set<string>();
  const names: string[] = [];
  for (const item of items) {
    const plain = (name: string): string => item.fields.find((f) => f.name === name && !f.secret)?.value ?? "";
    const raw = item.kind === "card" ? plain("cardholder") : item.kind === "identity" ? `${plain("first_name")} ${plain("last_name")}` : "";
    const name = raw.split(/\s+/).filter(Boolean).join(" ");
    if (name === "" || seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    names.push(name);
  }
  return names;
}
