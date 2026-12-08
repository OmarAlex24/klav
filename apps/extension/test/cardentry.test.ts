// A card typed by hand: the number spaced as printed, its network and bank
// from the bundled table (never the network), the Luhn check, the expiry
// as MM/YY, the code's length and the names on the person's cards. The
// same cases as the apps' CardEntryTests.swift.
import { describe, expect, it } from "vitest";
import {
  CARD_TABLE,
  caretAfterDigits,
  cardCheck,
  cardDigits,
  cardLabel,
  cardTitle,
  cvvLength,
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

  it("reads prefixes and ranges", () => {
    expect(prefixMatches("4", "4242")).toBe(true);
    expect(prefixMatches("2221-2720", "2500")).toBe(true);
    expect(prefixMatches("2221-2720", "2721")).toBe(false);
    expect(prefixMatches("2221-2720", "22")).toBe(false);
    expect(prefixMatches("51-55", "5")).toBe(false);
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
    expect(cardLabel(detectCard("4555 0252 6018 1597"))).toBe("BBVA · Visa");
    expect(cardLabel(detectCard("5267775260181593"))).toBe("Nu · Mastercard");
    expect(cardLabel(detectCard("4242424242424242"))).toBe("Visa");
    expect(cardLabel(detectCard("378282246310005"))).toBe("Amex");
    expect(cardLabel(detectCard("45550"))).toBe("Visa");
    expect(cardLabel(detectCard("9"))).toBeUndefined();
  });
});

describe("the number", () => {
  it("is spaced as printed, keeps digits only and stops at the network's length", () => {
    expect(formatCardNumber("4242424242424242")).toBe("4242 4242 4242 4242");
    expect(formatCardNumber("4242-4242 42a42")).toBe("4242 4242 4242");
    expect(formatCardNumber("378282246310005")).toBe("3782 822463 10005");
    expect(formatCardNumber("37828224631000599")).toBe("3782 822463 10005");
    expect(formatCardNumber("4242424242424242424")).toBe("4242 4242 4242 4242 424");
    expect(formatCardNumber("42424242424242424249")).toBe("4242 4242 4242 4242 424");
    expect(formatCardNumber("4242")).toBe("4242");
    expect(formatCardNumber("")).toBe("");
    expect(cardDigits("4242 4242-42")).toBe("4242424242");
  });

  it("is checked with Luhn once complete, and a failure is only said", () => {
    expect(luhn("4242424242424242")).toBe(true);
    expect(luhn("4242424242424241")).toBe(false);
    expect(cardCheck("4242 4242 4242 4242")).toBe("valid");
    expect(cardCheck("4242 4242 4242 4241")).toBe("fails");
    expect(cardCheck("4242 4242 4242")).toBeUndefined();
    expect(cardCheck("378282246310005")).toBe("valid");
    expect(cardCheck("378282246310006")).toBe("fails");
    // UnionPay numbers may fail it: nothing is said.
    expect(cardCheck("6200000000000006")).toBeUndefined();
    expect(cardCheck("6200000000000005")).toBe("valid");
    // A network Klav doesn't know: checked at 16.
    expect(cardCheck("9999999999999995")).toBe("valid");
    expect(cardCheck("9999999999999999")).toBe("fails");
  });

  it("suggests a title with the bank, the network and the last four digits", () => {
    expect(cardTitle("4555025260181597", unknown)).toBe("BBVA Visa •••• 1597");
    expect(cardTitle("378282246310005", unknown)).toBe("Amex •••• 0005");
    expect(cardTitle("4242424242424242", unknown)).toBe("Visa •••• 4242");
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
    expect(formatExpiry("12", "12/")).toBe("1");
    expect(formatExpiry("12//")).toBe("12/");
    expect(formatExpiry("12/289")).toBe("12/28");
    expect(formatExpiry("ab")).toBe("");
    expect(formatExpiry("1/28")).toBe("01/28");
    expect(formatExpiry("12/2028")).toBe("12/28");
    expect(formatExpiry("2028-12")).toBe("12/28");
  });

  it("is kept as YYYY-MM and read from what people write", () => {
    expect(storedExpiry("12/28")).toBe("2028-12");
    expect(storedExpiry("7/29")).toBe("2029-07");
    expect(storedExpiry("07/2031")).toBe("2031-07");
    expect(storedExpiry("2031-07")).toBe("2031-07");
    expect(storedExpiry("  ")).toBe("");
    expect(storedExpiry("13/28")).toBeUndefined();
    expect(storedExpiry("12/2")).toBeUndefined();
    expect(parseExpiry("00/28")).toBeUndefined();
  });

  it("says a month that doesn't exist, and a card that expired", () => {
    const now = new Date(2026, 11, 8);
    expect(expiryState("13", now)).toBe("month");
    expect(expiryState("00/2", now)).toBe("month");
    expect(expiryState("11/26", now)).toBe("expired");
    expect(expiryState("12/26", now)).toBeUndefined();
    expect(expiryState("01/27", now)).toBeUndefined();
    expect(expiryState("1", now)).toBeUndefined();
  });
});

describe("the code and the cardholder", () => {
  it("takes four digits for American Express, three for other networks, four while unknown", () => {
    expect(cvvLength("3782")).toBe(4);
    expect(cvvLength("4242")).toBe(3);
    expect(cvvLength("")).toBe(4);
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
