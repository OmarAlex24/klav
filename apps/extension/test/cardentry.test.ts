// A card typed by hand: the number spaced as printed, its network and bank
// from the bundled table (never the network), the Luhn check, the expiry
// as MM/YY, the code's length and the names on the person's cards. The
// same cases as the apps' CardEntryTests.swift. Whole numbers are published
// test numbers (Stripe's, the networks'); a bank is checked on its BIN
// alone, or on a test BIN mapped to a made-up bank, never on a number that
// could be someone's card.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CARD_TABLE,
  type CardTable,
  caretAfterDigits,
  cardCheck,
  cardDigits,
  cardLabel,
  cardTitle,
  cvvLength,
  cvvTooLong,
  detectCard,
  expiryState,
  formatCardNumber,
  formatExpiry,
  holderNames,
  luhn,
  parseExpiry,
  prefixMatches,
  storedExpiry,
} from "../src/ui/cardentry";

const unknown = (last4: string): string => `Card •••• ${last4}`;
/** The bundled networks with one made-up bank on Stripe's test BIN. */
const testTable: CardTable = { networks: CARD_TABLE.networks, issuers: [{ name: "Test Bank", prefixes: ["424242"] }] };

/** The apps' editor loop: each key changes the field, formatted from what it last showed («⌫» deletes). */
function typedExpiry(keys: string): string {
  let shown = "";
  for (const key of keys) {
    const text = key === "⌫" ? shown.slice(0, -1) : shown + key;
    shown = formatExpiry(text, shown);
    expect(formatExpiry(shown, shown), "formatting what it shows changes nothing").toBe(shown);
  }
  return shown;
}

describe("the table", () => {
  it("has every network the editor names, and each BIN once inside one of them", () => {
    expect(CARD_TABLE.networks.map((n) => n.id)).toEqual(["visa", "mastercard", "amex", "discover", "diners", "jcb", "unionpay", "carnet"]);
    const seen = new Set<string>();
    for (const issuer of CARD_TABLE.issuers) {
      for (const bin of issuer.prefixes) {
        expect(bin, issuer.name).toMatch(/^\d{6}$/);
        expect(seen.has(bin), bin).toBe(false);
        seen.add(bin);
        expect(detectCard(bin).network, bin).toBeDefined();
      }
    }
    for (const bank of ["BBVA", "Banamex", "Santander", "Banorte", "HSBC", "Scotiabank", "Nu", "Klar", "Stori", "Mercado Pago", "Chase", "Capital One", "Citi", "Bank of America"]) {
      expect(CARD_TABLE.issuers.some((i) => i.name === bank), bank).toBe(true);
    }
  });

  it("is bundled without its about text", () => {
    const about = (JSON.parse(readFileSync(join(import.meta.dirname, "..", "..", "..", "assets", "card-issuers", "card-issuers.json"), "utf8")) as { about: string }).about;
    expect(about.length).toBeGreaterThan(100);
    expect(Object.keys(CARD_TABLE)).toEqual(["networks", "issuers"]);
  });

  it("reads prefixes and ranges", () => {
    expect(prefixMatches("4", "4242")).toBe(true);
    expect(prefixMatches("2221-2720", "2500")).toBe(true);
    expect(prefixMatches("2221-2720", "2721")).toBe(false);
    expect(prefixMatches("2221-2720", "22")).toBe(false);
    expect(prefixMatches("51-55", "5")).toBe(false);
  });

  it("counts only ASCII digits", () => {
    expect(cardDigits("4️⃣2 ４2-a")).toBe("422");
    expect(formatCardNumber("4️⃣242 4242")).toBe("4242 4242");
  });
});

describe("the network and the bank", () => {
  it("names the network from the first digits", () => {
    const cases: [string, string | undefined][] = [
      ["4242", "visa"],
      ["5555", "mastercard"],
      ["2223", "mastercard"],
      ["3782", "amex"],
      ["3412", "amex"],
      ["6011", "discover"],
      ["6500", "discover"],
      ["3056", "diners"],
      ["3566", "jcb"],
      ["6200", "unionpay"],
      ["506300", "carnet"],
      ["627535", "carnet"],
      ["3", undefined],
      ["9999", undefined],
      ["", undefined],
    ];
    for (const [digits, network] of cases) expect(detectCard(digits).network?.id, digits).toBe(network);
  });

  it("names the bank from the BIN, and only with a network", () => {
    expect(cardLabel(detectCard("4555 02"))).toBe("BBVA · Visa");
    expect(cardLabel(detectCard("526777"))).toBe("Nu · Mastercard");
    expect(cardLabel(detectCard("4242424242424242"))).toBe("Visa");
    expect(cardLabel(detectCard("4242424242424242", testTable))).toBe("Test Bank · Visa");
    expect(cardLabel(detectCard("378282246310005"))).toBe("Amex");
    expect(cardLabel(detectCard("45550"))).toBe("Visa");
    expect(cardLabel(detectCard("9"))).toBeUndefined();
  });
});

describe("the number", () => {
  it("is spaced as printed, keeps digits only and stops at the network's length", () => {
    expect(formatCardNumber("4242424242424242")).toBe("4242 4242 4242 4242");
    expect(formatCardNumber("4242-4242 42a42")).toBe("4242 4242 4242");
    expect(formatCardNumber("4222222222222")).toBe("4222 2222 2222 2");
    expect(formatCardNumber("378282246310005")).toBe("3782 822463 10005");
    expect(formatCardNumber("3782822463")).toBe("3782 822463");
    expect(formatCardNumber("37828224631000599")).toBe("3782 822463 10005");
    expect(formatCardNumber("36227206271667")).toBe("3622 720627 1667");
    expect(formatCardNumber("3056930009020004")).toBe("3056 9300 0902 0004");
    expect(formatCardNumber("4242424242424242424")).toBe("4242 4242 4242 4242 424");
    expect(formatCardNumber("42424242424242424249")).toBe("4242 4242 4242 4242 424");
    expect(formatCardNumber("4242")).toBe("4242");
    expect(formatCardNumber("")).toBe("");
    expect(cardDigits("4242 4242-42")).toBe("4242424242");
  });

  it("says a failed Luhn check only once the number can't grow or the person leaves it", () => {
    expect(luhn("4242424242424242")).toBe(true);
    expect(luhn("4242424242424241")).toBe(false);
    expect(cardCheck("4242 4242 4242 4242")).toBe("valid");
    expect(cardCheck("4222222222222")).toBe("valid");
    // A 16-digit Visa that fails may still be a 19-digit one being typed.
    expect(cardCheck("4242 4242 4242 4241")).toBeUndefined();
    expect(cardCheck("4242 4242 4242 4241", true)).toBe("fails");
    expect(cardCheck("4242 4242 4242 4242 421")).toBe("fails");
    expect(cardCheck("4242 4242 4242")).toBeUndefined();
    expect(cardCheck("4242 4242 4242", true)).toBeUndefined();
    expect(cardCheck("378282246310005")).toBe("valid");
    expect(cardCheck("378282246310006")).toBe("fails");
    // Diners Club: 14 digits may become 16; 15 is no Diners length.
    expect(cardCheck("36227206271667")).toBe("valid");
    expect(cardCheck("36227206271668")).toBeUndefined();
    expect(cardCheck("362272062716671")).toBeUndefined();
    expect(cardCheck("3056930009020004")).toBe("valid");
    // UnionPay numbers may fail it: nothing is said.
    expect(cardCheck("6200000000000006")).toBeUndefined();
    expect(cardCheck("6200000000000006", true)).toBeUndefined();
    expect(cardCheck("6200000000000005")).toBe("valid");
    expect(cardCheck("9999999999999995")).toBe("valid");
    expect(cardCheck("9999999999999999")).toBeUndefined();
    expect(cardCheck("9999999999999999", true)).toBe("fails");
  });

  it("suggests a title with the bank, the network and the last four digits", () => {
    expect(cardTitle("4242424242424242", unknown, testTable)).toBe("Test Bank Visa •••• 4242");
    expect(cardTitle("378282246310005", unknown)).toBe("Amex •••• 0005");
    expect(cardTitle("4242424242424242", unknown)).toBe("Visa •••• 4242");
    expect(cardTitle("4222222222222", unknown)).toBe("Visa •••• 2222");
    expect(cardTitle("9999999999999995", unknown)).toBe("Card •••• 9995");
    expect(cardTitle("4242 4242 4242", unknown)).toBeUndefined();
  });

  it("puts the caret back after the same digits", () => {
    expect(caretAfterDigits("4242 4242 42", 4)).toBe(4);
    expect(caretAfterDigits("4242 4242 42", 5)).toBe(6);
    expect(caretAfterDigits("4242 4242 42", 0)).toBe(0);
    expect(caretAfterDigits("4242", 9)).toBe(4);
  });
});

describe("the expiry", () => {
  it("takes digits, puts the slash after the month and gives it back on delete", () => {
    expect(formatExpiry("1228")).toBe("12/28");
    expect(formatExpiry("12")).toBe("12/");
    expect(formatExpiry("1")).toBe("1");
    expect(formatExpiry("4")).toBe("04/");
    expect(formatExpiry("2")).toBe("2");
    expect(formatExpiry("28")).toBe("02/8");
    expect(formatExpiry("99/99")).toBe("99/99");
    expect(formatExpiry("2812")).toBe("28/12");
    expect(formatExpiry("12", "12/")).toBe("1");
    expect(formatExpiry("12//", "12/")).toBe("12/");
    expect(formatExpiry("12/289")).toBe("12/28");
    expect(formatExpiry("ab")).toBe("");
    expect(formatExpiry("1/28")).toBe("01/28");
    expect(formatExpiry("12/202")).toBe("12/202");
    expect(formatExpiry("12/2028")).toBe("12/28");
    expect(formatExpiry("122028")).toBe("12/28");
    expect(formatExpiry("2028-12")).toBe("12/28");
    expect(formatExpiry("2028")).toBe("2028");
    expect(formatExpiry("20281")).toBe("2028-1");
    expect(formatExpiry("202813")).toBe("2028-13");
  });

  it("takes a date typed key by key, slashes, four-digit years and years first included", () => {
    expect(typedExpiry("12/28")).toBe("12/28");
    expect(typedExpiry("4/28")).toBe("04/28");
    expect(typedExpiry("1/28")).toBe("01/28");
    expect(typedExpiry("1228")).toBe("12/28");
    expect(typedExpiry("12/2028")).toBe("12/28");
    expect(typedExpiry("2028-12")).toBe("12/28");
    expect(typedExpiry("2028/12")).toBe("12/28");
    expect(typedExpiry("12⌫")).toBe("1");
    expect(typedExpiry("12/28⌫⌫⌫")).toBe("1");
    expect(typedExpiry("2028-1⌫")).toBe("2028");
    // An incomplete year is never saved as another one.
    expect(typedExpiry("12/202")).toBe("12/202");
    expect(storedExpiry("12/202")).toBeUndefined();
    expect(storedExpiry("2028-1")).toBeUndefined();
  });

  it("pads a month of one digit only as the field grows, so it can be edited in place", () => {
    // `12/28` with the caret after the 2: Backspace leaves `1/28`, and a 1 there makes `11/28`, never `01/28` and then `01/12`.
    expect(formatExpiry("1/28", "12/28")).toBe("1/28");
    expect(formatExpiry("1/28", "11/28")).toBe("1/28");
    expect(formatExpiry("1/28", "1/28")).toBe("1/28");
    expect(formatExpiry("11/28", "1/28")).toBe("11/28");
    expect(formatExpiry("1/2", "1/28")).toBe("1/2");
    expect(formatExpiry("1/", "1/2")).toBe("1/");
    expect(storedExpiry("1/28")).toBe("2028-01");
    // Growing still pads it: typed key by key, or pasted.
    expect(typedExpiry("1/")).toBe("01/");
    expect(typedExpiry("4/28")).toBe("04/28");
    expect(typedExpiry("1/28")).toBe("01/28");
    expect(formatExpiry("1/28")).toBe("01/28");
  });

  it("is kept as YYYY-MM and read from what people write", () => {
    expect(storedExpiry("12/28")).toBe("2028-12");
    expect(storedExpiry("7/29")).toBe("2029-07");
    expect(storedExpiry("07/2031")).toBe("2031-07");
    expect(storedExpiry("2031-07")).toBe("2031-07");
    expect(storedExpiry("  ")).toBe("");
    expect(storedExpiry("13/28")).toBeUndefined();
    expect(storedExpiry("12/2")).toBeUndefined();
    expect(storedExpiry("12//28")).toBeUndefined();
    expect(storedExpiry("/12/28")).toBeUndefined();
    expect(storedExpiry("12/28/")).toBeUndefined();
    expect(parseExpiry("00/28")).toBeUndefined();
    // A four-digit year as cards print it is 2000–2099; klav-core's own form keeps any, in four digits as the apps do.
    expect(storedExpiry("01/0206")).toBeUndefined();
    expect(storedExpiry("12/1999")).toBeUndefined();
    expect(storedExpiry("01/2099")).toBe("2099-01");
    expect(storedExpiry("0206-01")).toBe("0206-01");
    expect(storedExpiry("1999-12")).toBe("1999-12");
  });

  it("says a month that doesn't exist, and a card that expired", () => {
    const now = new Date(2026, 11, 8);
    expect(expiryState("13", now)).toBe("month");
    expect(expiryState("00/2", now)).toBe("month");
    expect(expiryState("11/26", now)).toBe("expired");
    expect(expiryState("12/26", now)).toBeUndefined();
    expect(expiryState("01/27", now)).toBeUndefined();
    expect(expiryState("1", now)).toBeUndefined();
    expect(expiryState("2028", now)).toBeUndefined();
    expect(expiryState("2028-13", now)).toBe("month");
    expect(expiryState("12/202", now)).toBeUndefined();
  });
});

describe("the code and the cardholder", () => {
  it("takes four digits for American Express, three for other networks, four while unknown", () => {
    expect(cvvLength("3782")).toBe(4);
    expect(cvvLength("4242")).toBe(3);
    expect(cvvLength("")).toBe(4);
  });

  it("says a code longer than its network's, and never cuts it", () => {
    expect(cvvTooLong("1234", "4242424242424242")?.short).toBe("Visa");
    expect(cvvTooLong("1234", "378282246310005")).toBeUndefined();
    expect(cvvTooLong("123", "4242424242424242")).toBeUndefined();
    expect(cvvTooLong("1234", "")).toBeUndefined();
  });

  it("offers the names on cards and addresses, never a secret field", () => {
    const names = holderNames([
      { kind: "card", fields: [{ name: "cardholder", secret: false, value: "Ana  López" }, { name: "number", secret: true }] },
      { kind: "identity", fields: [{ name: "first_name", secret: false, value: "Ana" }, { name: "last_name", secret: false, value: "López" }] },
      { kind: "identity", fields: [{ name: "first_name", secret: false, value: "Luis" }] },
      { kind: "card", fields: [{ name: "cardholder", secret: true, value: "hidden" }] },
      { kind: "login", fields: [{ name: "username", secret: false, value: "ana" }] },
    ]);
    expect(names).toEqual(["Ana López", "Luis"]);
  });
});
