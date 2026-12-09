/**
 * ADR 0025 §5 and §6: a login saved on a sign-in host
 * (`login.acme.localhost`) on a sibling page (`app.acme.localhost`). The
 * menu offers it apart, «Related sites», with the saved host in view;
 * nothing fills it by itself, the person's click does, and the save bar
 * then offers «Add this site». Never the other way round. On a step that
 * asks only for the account, on a site no login is for, the menu offers the
 * saved email addresses and types only the one picked.
 */
import { resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { type Browser, clickIn, frameOf, launch, openMenu, shoot, startStack, type Stack, waitArmed, unlockInBrowser } from "./harness";
import { type Site, startSite } from "./site";

const shots = process.env.SCREENSHOTS === "1" ? resolve(import.meta.dirname, "..", "..", "..", "docs", "img", "extension") : undefined;
const SECRET = "MARKER-relacionado";
let stack: Stack;
let site: Site;
let browser: Browser;
const at = (host: string, path: string): string => `http://${host}:${String(site.port)}${path}`;

test.beforeAll(async () => {
  stack = await startStack();
  site = await startSite();
  for (const [title, username, host] of [
    ["Acme", "ana@example.com", "login.acme.localhost"],
    ["Beta", "bea", "app.beta.localhost"],
  ] as const) {
    stack.klav(["item", "add", "login", "--title", title, "--username", username, "--url", at(host, "/"), "--secret-stdin", "password"], {
      unlocked: true,
      stdin: `${SECRET}\n`,
    });
  }
  browser = await launch(stack);
  await unlockInBrowser(stack, browser);
});

test.afterAll(async () => {
  await browser.context.close();
  await site.close();
  stack.stop();
});

test("offers a sign-in host's login apart on a sibling, and fills it on click", async () => {
  const page = await browser.context.newPage();
  await page.goto(at("app.acme.localhost", "/login"));
  // Nothing is filled on load, and no card offers it by itself.
  await expect(page.locator("#password")).toHaveValue("");
  const menu = await openMenu(page, page.locator("#username"));
  await expect(menu.getByRole("heading", { name: "Related sites" })).toBeVisible();
  const choice = menu.getByRole("button", { name: /Acme/ });
  await expect(choice).toContainText("Saved for login.acme.localhost");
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
  await expect(bar.getByText("Add app.acme.localhost to this item?")).toBeVisible();
  await page.close();
});

test("never offers a sibling's login on a page called login.", async () => {
  const page = await browser.context.newPage();
  await page.goto(at("login.beta.localhost", "/login"));
  const menu = await openMenu(page, page.locator("#username"));
  await expect(menu.getByText(/No Klav login is for/)).toBeVisible();
  await expect(menu.getByRole("heading", { name: "Related sites" })).toHaveCount(0);
  await expect(menu.getByRole("button", { name: /Beta/ })).toHaveCount(0);
  await page.close();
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
