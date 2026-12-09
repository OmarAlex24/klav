// @vitest-environment jsdom
// Form detection and filling over HTML fixtures (test/fixtures). jsdom has
// no layout, so visibility is passed in.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { type Field, fieldsOf, groupsFor, scopeOf, takesEmail } from "../src/content/detect";
import { agentFill } from "../src/content/agent";
import { fillFields, matchOption } from "../src/content/fill";
import type { FillValue } from "../src/shared/protocol";

function load(name: string): void {
  const html = readFileSync(join(import.meta.dirname, "fixtures", name), "utf8");
  const parsed = new DOMParser().parseFromString(html, "text/html");
  document.body.replaceChildren(...[...parsed.body.childNodes].map((n) => document.importNode(n, true)));
}

function byId(id: string): HTMLInputElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`no #${id}`);
  return el as HTMLInputElement;
}

/** The roles of the scope of `#id`, as `{ id: role }`. */
function roles(id: string): Record<string, string> {
  return Object.fromEntries(fieldsOf(scopeOf(byId(id))).map((f) => [f.el.id, f.role]));
}

const always = (): boolean => true;
const login = (username: string, password: string, totp?: string): FillValue[] => [
  { name: "username", kind: "username", value: username },
  { name: "password", kind: "password", value: password },
  ...(totp ? [{ name: "totp", kind: "totp" as const, value: totp }] : []),
];

beforeEach(() => {
  document.body.replaceChildren();
});

describe("detection", () => {
  it("reads autocomplete and ignores search boxes", () => {
    load("login-autocomplete.html");
    expect(roles("u")).toEqual({ u: "username", p: "current-password" });
  });

  it("finds a Spanish login by its labels; an e-mail before a password is the username", () => {
    load("login-plain-es.html");
    expect(roles("correo")).toEqual({ correo: "username", clave: "current-password" });
  });

  it("takes an unnamed text box right before the password as the username", () => {
    load("login-unnamed.html");
    expect(roles("f1")).toEqual({ f1: "username", f2: "current-password" });
  });

  it("tells sign-up and change-password forms by their new passwords", () => {
    load("signup.html");
    expect(roles("email")).toEqual({ nombre: "given-name", email: "username", new1: "new-password", new2: "new-password" });
    load("change-password.html");
    expect(roles("old")).toEqual({ old: "current-password", new: "new-password", again: "new-password" });
  });

  it("reads GitHub's sign-in form: the account box is the username, the honeypot nothing", () => {
    // The first username of the scope is what a submit reports
    // (`reportSubmit`): here GitHub's `login`, never its hidden honeypot.
    load("github-login.html");
    const fields = fieldsOf(scopeOf(byId("password"))).map((f) => [f.el.name, f.role]);
    expect(fields).toEqual([
      ["login", "username"],
      ["password", "current-password"],
    ]);
  });

  it("sees a username-first sign-in step, but not a newsletter box", () => {
    load("username-first.html");
    expect(roles("identifier")).toEqual({ identifier: "username" });
    load("formless.html");
    expect(roles("news")).toEqual({ news: "email" });
  });

  it("finds one-time code fields, not promo codes", () => {
    load("otp.html");
    expect(roles("code")).toEqual({ code: "otp" });
    expect(roles("otp2")).toEqual({ otp2: "otp" });
    expect(roles("promo")).toEqual({});
  });

  it("finds card fields in Spanish, with month and year selects", () => {
    load("card-es.html");
    expect(roles("numero")).toEqual({
      titular: "cc-name",
      numero: "cc-number",
      mes: "cc-exp-month",
      anio: "cc-exp-year",
      cvv: "cc-csc",
    });
  });

  it("reads a security code next to a card number as the card's", () => {
    load("card-exp.html");
    expect(roles("cc")).toEqual({ cc: "cc-number", exp: "cc-exp", exp4: "cc-exp", sec: "cc-csc" });
  });

  it("finds address fields in Spanish (código postal is not a one-time code)", () => {
    load("address-es.html");
    expect(roles("cp")).toEqual({
      nom: "given-name",
      ape: "family-name",
      tel: "tel",
      mail: "email",
      dir: "address",
      cp: "postal-code",
      ciudad: "city",
      estado: "region",
      pais: "country",
    });
  });

  it("groups fields outside any form by their document", () => {
    load("formless.html");
    expect(roles("user")).toEqual({ user: "username", pass: "current-password" });
  });

  it("looks inside open shadow roots", () => {
    const host = document.createElement("x-login");
    const form = document.createElement("form");
    document.body.append(form);
    form.append(host);
    const shadow = host.attachShadow({ mode: "open" });
    const user = document.createElement("input");
    user.id = "su";
    user.autocomplete = "username";
    const pass = document.createElement("input");
    pass.type = "password";
    pass.id = "sp";
    shadow.append(user, pass);
    expect(scopeOf(pass)).toBe(form);
    expect(fieldsOf(form).map((f) => [f.el.id, f.role])).toEqual([
      ["su", "username"],
      ["sp", "current-password"],
    ]);
  });

  it("knows a field that takes an email address on its own (ADR 0025 §6)", () => {
    const takes = (id: string): boolean => {
      const fields = fieldsOf(scopeOf(byId(id)));
      return takesEmail(fields.find((f) => f.el.id === id) as Field, fields);
    };
    // A step that asks only for the account, or an address box alone.
    load("username-first.html");
    expect(takes("identifier")).toBe(true);
    load("formless.html");
    expect(takes("news")).toBe(true);
    // Next to a password: only a box that says it wants an e-mail.
    load("login-plain-es.html");
    expect(takes("correo")).toBe(true);
    expect(takes("clave")).toBe(false);
    html(`<form><input id=u name=user><input id=pw type=password></form>`);
    expect(takes("u")).toBe(false);
    html(`<form><input id=u name=user autocomplete="section-a email"><input id=pw type=password></form>`);
    expect(takes("u")).toBe(true);
    // Never a code or a card field.
    html(`<form><input id=code autocomplete=one-time-code></form><form><input id=cc autocomplete=cc-number></form>`);
    expect(takes("code")).toBe(false);
    expect(takes("cc")).toBe(false);
  });

  it("offers logins on login fields and cards next to addresses", () => {
    load("login-plain-es.html");
    const fields = fieldsOf(scopeOf(byId("clave")));
    expect(groupsFor(fields[1] as Field, fields)).toEqual(["login"]);
    load("address-es.html");
    const address = fieldsOf(scopeOf(byId("dir")));
    expect(groupsFor(address[4] as Field, address)).toEqual(["identity"]);
  });
});

/** Puts `html` in the page. */
function html(markup: string): void {
  const parsed = new DOMParser().parseFromString(markup, "text/html");
  document.body.replaceChildren(...[...parsed.body.childNodes].map((n) => document.importNode(n, true)));
}

/** Six one-character text boxes (a React OTP input), with `before` in their container. */
const splitText = (before: string, label = ""): string =>
  `<div class="otp">${before}<div class="boxes">${[1, 2, 3, 4, 5, 6].map((n) => `<div><input id="b${String(n)}" type="text" maxlength="1"${label ? ` aria-label="${label} ${String(n)}"` : ""}></div>`).join("")}</div><button>Verify</button></div>`;

describe("one-time codes in plain text boxes", () => {
  it("takes a short text or tel box whose words say code", () => {
    html(`<form><label for="c">Enter code</label><input id="c" type="text" maxlength="6"></form>
      <form><input id="t" type="tel" maxlength="6" name="otp_code"></form>
      <form><input id="pat" type="text" pattern="[0-9]{6}" aria-label="Code"></form>
      <form><input id="pat2" pattern="\\d{6}" placeholder="Login code"></form>
      <form><input id="pin" type="text" maxlength="4" name="pin"></form>`);
    expect(roles("c")).toEqual({ c: "otp" });
    expect(roles("t")).toEqual({ t: "otp" });
    expect(roles("pat")).toEqual({ pat: "otp" });
    expect(roles("pat2")).toEqual({ pat2: "otp" });
    expect(roles("pin")).toEqual({ pin: "otp" });
  });

  it("takes «the code we e-mailed you» as the code, not the address", () => {
    html(`<form><input id="em" type="text" maxlength="6" aria-label="Code sent to your email"></form>`);
    expect(roles("em")).toEqual({ em: "otp" });
  });

  it("takes six one-character text boxes as a split code when their container asks for one", () => {
    html(splitText("<p>Enter the 6-digit code from your authenticator app</p>"));
    expect(roles("b1")).toEqual({ b1: "otp", b2: "otp", b3: "otp", b4: "otp", b5: "otp", b6: "otp" });
    // Their own labels are enough («Digit 1»…), in a container that says nothing.
    html(splitText("", "Digit"));
    expect(roles("b1")).toEqual({ b1: "otp", b2: "otp", b3: "otp", b4: "otp", b5: "otp", b6: "otp" });
  });

  it("takes a box of one character with a digit keyboard (`type=tel`) as a digit, never a phone", () => {
    html(`<form><p>Verification</p>${[1, 2, 3, 4].map((n) => `<input id="t${String(n)}" type="tel" maxlength="1">`).join("")}</form>`);
    expect(roles("t1")).toEqual({ t1: "otp", t2: "otp", t3: "otp", t4: "otp" });
  });

  it("takes a lone box that says nothing under words that ask for a two-factor code (app.northflank.com)", () => {
    // A React page: no form, no label; the prompt is a heading and a paragraph.
    html(`<header><input id="q" type="search" placeholder="Search docs"></header>
      <main><div class="card"><h2>Two-factor authentication</h2>
        <p>Enter the code from your authenticator app to continue.</p>
        <div class="field"><input id="nf" type="text"></div>
        <button>Verify</button><a href="/recovery">Use a recovery code</a></div></main>`);
    expect(roles("nf")).toEqual({ nf: "otp" });
    // In Spanish too, in a form.
    html(`<form><h2>Verificación en dos pasos</h2><p>Escribe el código de 6 dígitos de tu app.</p><input id="es" type="text" name="valor"><button>Continuar</button></form>`);
    expect(roles("es")).toEqual({ es: "otp" });
  });

  it("does not take a search box, a sign-up or a phone box for a code", () => {
    html(`<div><h3>Search the help center: two-factor codes</h3><input id="s1" type="search"></div>
      <div><p>Find a verification code in your history</p><input id="s2" type="text" name="q" placeholder="Search"></div>`);
    expect(roles("s1")).toEqual({});
    expect(roles("s2")).toEqual({});
    html(`<form><h2>Create your account: we will send a verification code</h2><input id="nick" type="text"><input id="pw" type="password"></form>`);
    expect(roles("nick")).toEqual({ nick: "username", pw: "current-password" });
    html(`<div><h2>Two-factor authentication</h2><p>We text a code to this phone</p><input id="ph" type="tel" aria-label="Phone number"></div>`);
    expect(roles("ph")).toEqual({ ph: "tel" });
  });

  it("does not take a postal, promo or coupon code for a one-time code", () => {
    html(`<form><input id="zip" type="text" maxlength="5" aria-label="ZIP code"></form>
      <form><input id="pc" type="text" maxlength="8" placeholder="Postcode"></form>
      <form><label for="promo">Promo code</label><input id="promo" type="text" maxlength="8"></form>
      <div><p>Have a coupon? Enter the 6-digit code to verify your discount.</p><input id="coupon" type="text"></div>`);
    expect(roles("zip")).toEqual({ zip: "postal-code" });
    expect(roles("pc")).toEqual({ pc: "postal-code" });
    expect(roles("promo")).toEqual({});
    expect(roles("coupon")).toEqual({});
  });

  it("keeps a card's CVV the card's", () => {
    html(`<form><input id="num" autocomplete="cc-number"><input id="cvv" type="text" maxlength="4" aria-label="Security code"><input id="cvc" type="text" maxlength="3" placeholder="CVC"></form>`);
    expect(roles("num")).toEqual({ num: "cc-number", cvv: "cc-csc", cvc: "cc-csc" });
  });

  it("does not take one-character boxes that ask for no code (a word game)", () => {
    html(`<div><p>Guess the word</p>${[1, 2, 3, 4, 5].map((n) => `<input id="w${String(n)}" type="text" maxlength="1">`).join("")}</div>`);
    expect(roles("w1")).toEqual({});
  });
});

describe("filling", () => {
  it("types the username and password and fires input events", () => {
    load("login-autocomplete.html");
    const seen: string[] = [];
    byId("u").addEventListener("input", () => seen.push("u"));
    byId("p").addEventListener("change", () => seen.push("p"));
    const names = fillFields("login", login("ana", "s3cret"), fieldsOf(scopeOf(byId("u"))), always);
    expect(names).toEqual(["username", "password"]);
    expect(byId("u").value).toBe("ana");
    expect(byId("p").value).toBe("s3cret");
    expect(seen).toEqual(["u", "p"]);
  });

  it("skips fields the person cannot see", () => {
    load("login-autocomplete.html");
    const visible = (el: Element): boolean => el.id !== "p";
    fillFields("login", login("ana", "s3cret"), fieldsOf(scopeOf(byId("u"))), visible);
    expect(byId("u").value).toBe("ana");
    expect(byId("p").value).toBe("");
  });

  it("fills only the current password of a change-password form", () => {
    load("change-password.html");
    fillFields("login", login("ana", "old-one"), fieldsOf(scopeOf(byId("old"))), always);
    expect([byId("old").value, byId("new").value, byId("again").value]).toEqual(["old-one", "", ""]);
  });

  it("does not put a login's password into a sign-up form", () => {
    load("signup.html");
    fillFields("login", login("ana@example.com", "pw"), fieldsOf(scopeOf(byId("email"))), always);
    expect(byId("email").value).toBe("ana@example.com");
    expect([byId("new1").value, byId("new2").value]).toEqual(["", ""]);
  });

  it("types an agent's login into a sign-up form: the password and its confirmation", () => {
    load("signup.html");
    const { filled } = agentFill(document, "login", login("ana@example.com", "pw"), [], always);
    expect(filled.sort()).toEqual(["password", "username"]);
    expect([byId("email").value, byId("new1").value, byId("new2").value]).toEqual(["ana@example.com", "pw", "pw"]);
  });

  it("types an agent's login only into the current password of a change-password form", () => {
    load("change-password.html");
    agentFill(document, "login", login("ana", "old-one"), [], always);
    expect([byId("old").value, byId("new").value, byId("again").value]).toEqual(["old-one", "", ""]);
  });

  it("types the one-time code with the login", () => {
    load("otp.html");
    fillFields("login", login("ana", "pw", "123456"), fieldsOf(scopeOf(byId("code"))), always);
    expect(byId("code").value).toBe("123456");
  });

  it("types a code split in one box per digit, a digit in each", () => {
    load("otp-digits.html");
    expect(roles("d1")).toEqual({ d1: "otp", d2: "otp", d3: "otp", d4: "otp", d5: "otp", d6: "otp" });
    expect(roles("p1")).toEqual({});
    const filled = fillFields("login", [{ name: "totp", kind: "totp", value: "289591" }], fieldsOf(scopeOf(byId("d1"))), always);
    expect(filled).toEqual(["totp"]);
    expect(["d1", "d2", "d3", "d4", "d5", "d6"].map((id) => byId(id).value).join("")).toBe("289591");
  });

  it("types a code saved on its own into one code box, and nothing else", () => {
    html(`<form><input id="user" autocomplete="username"><input id="c" type="text" maxlength="6" aria-label="Code"></form>`);
    const values: FillValue[] = [
      { name: "account", kind: "username", value: "ana" },
      { name: "totp", kind: "totp", value: "123456" },
    ];
    expect(fillFields("totp", values, fieldsOf(scopeOf(byId("c"))), always)).toEqual(["totp"]);
    expect(byId("c").value).toBe("123456");
    expect(byId("user").value).toBe("");
  });

  it("types a code saved on its own into six one-character text boxes, a digit in each", () => {
    html(splitText("<p>Enter the 6-digit code from your authenticator app</p>"));
    const filled = fillFields("totp", [{ name: "totp", kind: "totp", value: "289591" }], fieldsOf(scopeOf(byId("b1"))), always);
    expect(filled).toEqual(["totp"]);
    expect(["b1", "b2", "b3", "b4", "b5", "b6"].map((id) => byId(id).value).join("")).toBe("289591");
  });

  it("types a code saved on its own into the lone box of a two-factor page", () => {
    html(`<main><h2>Two-factor authentication</h2><p>Enter the code from your authenticator app.</p><div><input id="nf" type="text"></div><button>Verify</button></main>`);
    expect(fillFields("totp", [{ name: "totp", kind: "totp", value: "593612" }], fieldsOf(scopeOf(byId("nf"))), always)).toEqual(["totp"]);
    expect(byId("nf").value).toBe("593612");
  });

  it("types card expiry dates in the shape each field asks for", () => {
    const card: FillValue[] = [
      { name: "cardholder", kind: "text", value: "Ana Pérez" },
      { name: "number", kind: "concealed", value: "4242424242424242" },
      { name: "expiry", kind: "month_year", value: "09/27" },
      { name: "cvv", kind: "concealed", value: "123" },
    ];
    load("card-es.html");
    fillFields("card", card, fieldsOf(scopeOf(byId("numero"))), always);
    expect(byId("titular").value).toBe("Ana Pérez");
    expect(byId("numero").value).toBe("4242424242424242");
    expect((document.getElementById("mes") as HTMLSelectElement).value).toBe("9");
    expect((document.getElementById("anio") as HTMLSelectElement).value).toBe("2027");
    expect(byId("cvv").value).toBe("123");
    load("card-exp.html");
    fillFields("card", card, fieldsOf(scopeOf(byId("cc"))), always);
    expect(byId("exp").value).toBe("09/27");
    expect(byId("exp4").value).toBe("09/2027");
    expect(byId("sec").value).toBe("123");
  });

  it("fills an address, choosing select options by their text", () => {
    load("address-es.html");
    const identity: FillValue[] = [
      { name: "first_name", kind: "text", value: "Ana" },
      { name: "last_name", kind: "text", value: "Pérez" },
      { name: "email", kind: "email", value: "ana@example.com" },
      { name: "postal_code", kind: "text", value: "44100" },
      { name: "region", kind: "text", value: "Jalisco" },
      { name: "country", kind: "text", value: "mexico" },
    ];
    fillFields("identity", identity, fieldsOf(scopeOf(byId("nom"))), always);
    expect([byId("nom").value, byId("ape").value, byId("mail").value, byId("cp").value]).toEqual([
      "Ana",
      "Pérez",
      "ana@example.com",
      "44100",
    ]);
    expect((document.getElementById("estado") as HTMLSelectElement).value).toBe("JAL");
    expect((document.getElementById("pais") as HTMLSelectElement).value).toBe("MX");
  });

  it("matches select options by number ignoring leading zeros", () => {
    load("card-es.html");
    const mes = document.getElementById("mes") as HTMLSelectElement;
    expect(matchOption(mes, "01")?.value).toBe("1");
    expect(matchOption(mes, "13")).toBeUndefined();
  });
});

describe("approvals", () => {
  it("shows an item reference as its title and place", async () => {
    const { describeTarget } = await import("../src/ui/strings");
    expect(describeTarget("klav://Personal/General/Sitio%20local")).toEqual({ title: "Sitio local", where: "Personal / General" });
    expect(describeTarget("klav://Personal/Café con leche/Sitio local/password")).toEqual({
      title: "Sitio local (password)",
      where: "Personal / Café con leche",
    });
    expect(describeTarget("klav://Personal/General/50%25 off")).toEqual({ title: "50% off", where: "Personal / General" });
    expect(describeTarget("klav://Trabajo/Backend/Stripe/api_key")).toEqual({ title: "Stripe (api_key)", where: "Trabajo / Backend" });
    expect(describeTarget("something else")).toEqual({ title: "something else" });
  });
});
