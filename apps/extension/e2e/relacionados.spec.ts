/**
 * ADR 0025 §5 and §6. A login saved on Google's sign-in host
 * (`accounts.google.com`) on another host of the same group of the curated
 * table (`mail.google.com`): the menu offers it apart, «Related sites»,
 * with the saved host in view; nothing fills it by itself, the person's
 * click does, and the save bar then offers «Add this site». Only the table
 * relates hosts: a login saved on a sign-in host of another domain
 * (`login.acme.localhost`) is nothing to its sibling (`app.acme.localhost`),
 * nor the other way round. On a step that asks only for the account, on a
 * site no login is for, the menu offers the saved email addresses and types
 * only the one picked.
 *
 * A related site takes names of the table, over https: the local site is
 * also served over HTTPS with a throwaway certificate, and this Chromium
 * alone maps those names to it (as tiendas.spec.ts does).
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { type Browser, clickIn, frameOf, launch, openMenu, shoot, startStack, type Stack, waitArmed, unlockInBrowser } from "./harness";
import { type Site, startSite } from "./site";

const shots = process.env.SCREENSHOTS === "1" ? resolve(import.meta.dirname, "..", "..", "..", "docs", "img", "extension") : undefined;
const SECRET = "MARKER-relacionado";
/** The names of the table this test maps to the local HTTPS site. */
const MAPPED = ["accounts.google.com", "mail.google.com", "docs.google.com"];
let stack: Stack;
let site: Site;
let tls: Site;
let browser: Browser;
const at = (host: string, path: string): string => `http://${host}:${String(site.port)}${path}`;

test.beforeAll(async () => {
  stack = await startStack();
  site = await startSite();
  // A certificate for this run only; Chromium is told to accept it.
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=mail.google.com", "-keyout", join(stack.dir, "site.key"), "-out", join(stack.dir, "site.crt")],
    { stdio: "ignore" },
  );
  tls = await startSite({ tls: { key: readFileSync(join(stack.dir, "site.key")), cert: readFileSync(join(stack.dir, "site.crt")) } });
  for (const [title, username, url] of [
    ["Google", "ana@example.com", "https://accounts.google.com/"],
    ["Acme", "ana@example.com", at("login.acme.localhost", "/")],
    ["Beta", "bea", at("app.beta.localhost", "/")],
  ] as const) {
    stack.klav(["item", "add", "login", "--title", title, "--username", username, "--url", url, "--secret-stdin", "password"], {
      unlocked: true,
      stdin: `${SECRET}\n`,
    });
  }
  const rules = MAPPED.map((host) => `MAP ${host} 127.0.0.1:${String(tls.port)}`).join(", ");
  browser = await launch(stack, { args: [`--host-resolver-rules=${rules}`, "--ignore-certificate-errors"] });
  await unlockInBrowser(stack, browser);
});

test.afterAll(async () => {
  await browser.context.close();
  await tls.close();
  await site.close();
  stack.stop();
});

test("offers a login of another host of the company apart, and fills it on click", async () => {
  const page = await browser.context.newPage();
  await page.goto("https://mail.google.com/login");
  // Nothing is filled on load, and no card offers it by itself.
  await expect(page.locator("#password")).toHaveValue("");
  const menu = await openMenu(page, page.locator("#username"));
  await expect(menu.getByRole("heading", { name: "Related sites" })).toBeVisible();
  const choice = menu.getByRole("button", { name: /Google/ });
  await expect(choice).toContainText("Saved for accounts.google.com");
  await expect(menu.getByText(/No Klav login is for/)).toHaveCount(0);
  // A username next to a password: the login fills it, no address alone.
  await expect(menu.getByRole("heading", { name: "Saved email addresses" })).toHaveCount(0);
  expect(page.frames().some((f) => f.url().includes("/card.html"))).toBe(false);
  await waitArmed(page);
  await shoot(page, shots, "menu-relacionados");
  await clickIn(choice);
  await expect(page.locator("#username")).toHaveValue("ana@example.com");
  await expect(page.locator("#password")).toHaveValue(SECRET);
  const bar = await frameOf(page, "/save.html");
  await expect(bar.getByText("Add mail.google.com to this item?")).toBeVisible();
  await page.close();
});

test("never offers it on the company's host for other people's pages", async () => {
  const page = await browser.context.newPage();
  // Google Forms lives on `docs.google.com`: a user-content host of the group.
  await page.goto("https://docs.google.com/login");
  const menu = await openMenu(page, page.locator("#username"));
  await expect(menu.getByText(/No Klav login is for/)).toBeVisible();
  await expect(menu.getByRole("heading", { name: "Related sites" })).toHaveCount(0);
  await expect(menu.getByRole("button", { name: /Google/ })).toHaveCount(0);
  await page.close();
});

test("relates no sibling of a sign-in host outside the table, in either direction", async () => {
  for (const [host, title] of [
    ["app.acme.localhost", /Acme/],
    ["login.beta.localhost", /Beta/],
  ] as const) {
    const page = await browser.context.newPage();
    await page.goto(at(host, "/login"));
    const menu = await openMenu(page, page.locator("#username"));
    await expect(menu.getByText(/No Klav login is for/)).toBeVisible();
    await expect(menu.getByRole("heading", { name: "Related sites" })).toHaveCount(0);
    await expect(menu.getByRole("button", { name: title })).toHaveCount(0);
    await page.close();
  }
});

test("on a step that asks only for the account, types a saved address and nothing else", async () => {
  const page = await browser.context.newPage();
  await page.goto(at("tienda.localhost", "/identifier"));
  const menu = await openMenu(page, page.locator("#email"));
  await expect(menu.getByText(/No Klav login is for/)).toBeVisible();
  await expect(menu.getByRole("heading", { name: "Saved email addresses" })).toBeVisible();
  const choice = menu.getByRole("button", { name: /ana@example\.com/ });
  await expect(choice).toContainText("Email only, no password");
  // Only addresses: a username that is not one is never offered.
  await expect(menu.getByRole("button", { name: /bea/ })).toHaveCount(0);
  await waitArmed(page);
  await shoot(page, shots, "menu-correos");
  await clickIn(choice);
  await expect(page.locator("#email")).toHaveValue("ana@example.com");
  // Nothing pressed: the page is still the account step.
  await expect(page).toHaveURL(at("tienda.localhost", "/identifier"));
  expect(site.posts.some((p) => p.has("identifier"))).toBe(false);
  await page.close();
});
