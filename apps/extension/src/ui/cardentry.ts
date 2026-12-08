/**
 * A card typed by hand in «Nuevo elemento»: the number spaced as it is
 * printed, its network and bank from its first digits, the Luhn check, the
 * expiry as `MM/YY` (klav-core keeps `YYYY-MM`) and the verification
 * code's length. The same rules as the apps' `CardEntry.swift`, from the
 * same table (`assets/card-issuers/card-issuers.json`, bundled at build
 * time). All of it offline: no digit of a card is ever sent anywhere.
 */
import table from "../../../../assets/card-issuers/card-issuers.json";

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
  /** How the number is spaced; absent is groups of four. */
  groups?: number[];
}

export interface CardTable {
  networks: CardNetwork[];
  issuers: { name: string; prefixes: string[] }[];
}

export const CARD_TABLE: CardTable = table;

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
 * `4242424242424242` → `4242 4242 4242 4242`; American Express as it is
 * printed, `3782 822463 10005`. Digits past the network's longest number
 * are dropped. Never a space after the last group, so deleting goes back
 * over the spaces as if they weren't there.
 */
export function formatCardNumber(text: string, from: CardTable = CARD_TABLE): string {
  const network = detectCard(text, from).network;
  const digits = cardDigits(text).slice(0, network ? Math.max(...network.lengths) : LONGEST);
  const sizes = network?.groups ?? [];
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
 * What the form says under a number once it has one of its network's
 * lengths (16 or 19 when the network is unknown): it passes the Luhn
 * check, or fails it (said, never refused). Nothing before, nor for a
 * network whose numbers may fail it.
 */
export function cardCheck(number: string, from: CardTable = CARD_TABLE): "valid" | "fails" | undefined {
  const digits = cardDigits(number);
  const network = detectCard(digits, from).network;
  if (!(network?.lengths ?? [16, 19]).includes(digits.length)) return undefined;
  if (luhn(digits)) return "valid";
  return network?.luhn === false ? undefined : "fails";
}

/**
 * «BBVA Visa •••• 4242», «Amex •••• 1005», «Visa •••• 4242»: the title a
 * new card suggests until the person writes one. The last four digits are
 * what Klav already shows of a card without asking (the fill menu's
 * hint). `unknown` titles a number of no network it knows.
 */
export function cardTitle(number: string, unknown: (last4: string) => string, from: CardTable = CARD_TABLE): string | undefined {
  const digits = cardDigits(number);
  const found = detectCard(digits, from);
  if (digits.length < (found.network ? Math.min(...found.network.lengths) : 12)) return undefined;
  const last = digits.slice(-4);
  if (!found.network) return unknown(last);
  return [found.bank, found.network.short, `•••• ${last}`].filter(Boolean).join(" ");
}

/** A month and a year as people write them: `MM/YY`, `MM/YYYY`, `M/YY` or klav-core's `YYYY-MM`. */
export function parseExpiry(text: string): { year: number; month: number } | undefined {
  const trimmed = text.replace(/\s+/g, "");
  const iso = /^(\d{4})[-/.](\d{2})$/.exec(trimmed);
  const printed = /^(\d{1,2})[-/.](\d{2}|\d{4})$/.exec(trimmed);
  let year: number;
  let month: number;
  if (iso) {
    year = Number(iso[1]);
    month = Number(iso[2]);
  } else if (printed) {
    month = Number(printed[1]);
    year = Number(printed[2]);
    if (year < 100) year += 2000;
  } else {
    return undefined;
  }
  return month >= 1 && month <= 12 ? { year, month } : undefined;
}

const two = (n: number): string => String(n).padStart(2, "0");

/**
 * What the expiry field shows as the person types: digits only, the slash
 * after the month (`1228` → `12/28`), and a first digit that can't start a
 * month is its second (`4` → `04/`). `previous` is what it showed before:
 * deleting the slash takes the month's last digit with it. A pasted
 * `12/2028` or `2028-12` becomes `12/28`.
 */
export function formatExpiry(text: string, previous = ""): string {
  const trimmed = text.trim();
  if (/[/.-]/.test(trimmed) && cardDigits(trimmed).length > 4) {
    const parsed = parseExpiry(trimmed);
    if (parsed) return `${two(parsed.month)}/${two(parsed.year % 100)}`;
  }
  let digits = cardDigits(text);
  if (previous.endsWith("/") && text === previous.slice(0, -1)) digits = digits.slice(0, -1);
  else if (/^[1-9][/.-]/.test(trimmed)) digits = `0${digits}`; // «1/28»: January
  if (digits.length === 1 && Number(digits) > 1) digits = `0${digits}`;
  digits = digits.slice(0, 4);
  return digits.length < 2 ? digits : `${digits.slice(0, 2)}/${digits.slice(2)}`;
}

/** `12/28` → `2028-12`, as klav-core keeps it; empty stays empty, and undefined when it isn't a month and a year. */
export function storedExpiry(shown: string): string | undefined {
  if (shown.trim() === "") return "";
  const parsed = parseExpiry(shown);
  return parsed ? `${String(parsed.year)}-${two(parsed.month)}` : undefined;
}

/**
 * What the form says under the expiry: a month that doesn't exist, or a
 * card that expired (said gently, never refused). A card is good until the
 * end of its month.
 */
export function expiryState(shown: string, now: Date = new Date()): "month" | "expired" | undefined {
  const digits = cardDigits(shown);
  if (digits.length >= 2) {
    const month = Number(digits.slice(0, 2));
    if (month < 1 || month > 12) return "month";
  }
  const parsed = digits.length === 4 ? parseExpiry(shown) : undefined;
  if (!parsed) return undefined;
  return parsed.year * 12 + parsed.month < now.getFullYear() * 12 + now.getMonth() + 1 ? "expired" : undefined;
}

/** The verification code's digits: four for American Express, three for the other networks Klav knows, up to four while the number doesn't say. */
export function cvvLength(number: string, from: CardTable = CARD_TABLE): number {
  return detectCard(number, from).network?.cvv ?? 4;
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
