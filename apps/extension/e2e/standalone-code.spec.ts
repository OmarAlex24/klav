/**
 * A one-time code saved on its own (kind `totp`, an Authenticator import)
 * for a site with no login in Klav, as on app.northflank.com: its sign-in
 * code page asks in a heading and a paragraph, and its box is a plain
 * `<input type="text">` with no label. The popup's «All» shows the code
 * under «On <host>» with its live digits, «Copy» and «Fill», and not again
 * below; the code box opens the menu with it, and a click fills it, in one
 * box or in one box per digit. A page that only puts the site's name
 * before its own domain gets none of it.
 */
import { resolve } from "node:path";
import { expect, type Page, test } from "@playwright/test";
import { type Browser, clickIn, frameOf, launch, openMenu, shoot, type Stack, startStack, unlockInBrowser, waitArmed } from "./harness";
import { type CodeSite, startCodeSite } from "./code-site";

const shots = process.env.SCREENSHOTS === "1" ? resolve(import.meta.dirname, "..", "..", "..", "docs", "img", "extension") : undefined;
/** Example seeds (RFC 6238-style test values), never real accounts. */
const SEEDS = ["JBSWY3DPEHPK3PXP", "GEZDGNBVGY3TQOJQ"];
let stack: Stack | undefined;
let site: CodeSite | undefined;
let browser: Browser | undefined;

function running(): { stack: Stack; site: CodeSite; browser: Browser } {
  if (!stack || !site || !browser) throw new Error("the stack did not start");
  return { stack, site, browser };
}

test.beforeAll(async () => {
  const mine = await startStack();
  stack = mine;
  site = await startCodeSite();
  // Only codes on their own: Northflank's names its site by its title (a
  // bare key, no issuer, no URL); Globex's names another site.
  mine.klav(["item", "add", "totp", "--title", "Northflank", "--secret-stdin", "totp"], { unlocked: true, stdin: `${SEEDS[0]}\n` });
  mine.klav(["item", "add", "totp", "--title", "Globex", "--secret-stdin", "totp"], { unlocked: true, stdin: `${SEEDS[1]}\n` });
  browser = await launch(mine);
  await unlockInBrowser(mine, browser);
  await browser.context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: site.origin("app.northflank.localhost") });
});

// Everything started is stopped, also when the start failed halfway.
test.afterAll(async () => {
  await browser?.context.close();
  await site?.close();
  stack?.stop();
});

/** Northflank's code before and after an action, in case the 30 s window turned over during it. */
async function northflankCodes(
  action: () => Promise<string>,
  beforeCode?: string,
): Promise<{ value: string; codes: string[] }> {
  const { stack } = running();
  const before = beforeCode ?? (await stack.klavInTerminal(["totp", "Northflank"])).trim();
  const value = await action();
  const after = (await stack.klavInTerminal(["totp", "Northflank"])).trim();
  return { value, codes: [before, after] };
}

/** The popup in a tab behind `url`, which stays the active tab. */
async function popupOn(url: string): Promise<{ page: Page; popup: Page }> {
  const { browser } = running();
  const page = await browser.context.newPage();
  await page.goto(url);
  const popup = await browser.context.newPage();
  await page.bringToFront();
  await popup.setViewportSize({ width: 360, height: 560 });
  await popup.goto(browser.extensionUrl("popup.html"));
  return { page, popup };
}

test("«All» shows the page's code saved on its own with its live code, Copy and Fill, and «Fill» types it", async () => {
  const { site, stack } = running();
  // Capture before opening the popup: ⌘C copies the live code shown on screen
  // (fetched when the popup opened) unless less than 2 s remain.
  const beforeOpen = (await stack.klavInTerminal(["totp", "Northflank"])).trim();
  const { page, popup } = await popupOn(site.url("app.northflank.localhost", "/2fa"));
  const top = popup.locator("section", { has: popup.getByRole("heading", { name: "On app.northflank.localhost" }) });
  await expect(top.locator(".row-title")).toHaveText(["Northflank"]);
  await expect(top.locator(".row-sub")).toHaveText(["One-time code"]);
  await expect(top.getByRole("group", { name: "One-time code for Northflank" })).toContainText(/^\d{3} \d{3}$/);
  await expect(top.getByRole("button", { name: "Copy code for Northflank" })).toBeVisible();
  await expect(top.getByRole("button", { name: "Fill Northflank" })).toBeVisible();
  // Below, the vault lists it once more without a second live code; Globex keeps its own.
  const below = popup.locator("section", { has: popup.getByRole("heading", { name: "Your vault" }) });
  await expect(below.locator(".row-title")).toHaveText(["Globex", "Northflank"]);
  await expect(below.locator(".row", { hasText: "Northflank" }).locator(".row-totp")).toHaveCount(0);
  await expect(below.locator(".row", { hasText: "Globex" }).locator(".row-totp")).toHaveCount(1);
  await expect(popup.locator(".live")).toHaveCount(1);
  if (shots) {
    await popup.bringToFront();
    await shoot(popup, shots, "popup-codigo-suelto");
  }

  // ⌘C (Ctrl+C elsewhere) with nothing selected copies the page's code.
  const copied = await northflankCodes(async () => {
    await popup.bringToFront();
    await popup.keyboard.press("ControlOrMeta+c");
    await expect(popup.getByRole("status")).toHaveText("Copied");
    await page.bringToFront();
    return page.evaluate(() => navigator.clipboard.readText());
  }, beforeOpen);
  expect(copied.codes).toContain(copied.value);

  const filled = await northflankCodes(async () => {
    await page.bringToFront();
    const closed = popup.waitForEvent("close");
    await popup.getByRole("button", { name: "Fill Northflank" }).click();
    await closed;
    await expect(page.locator("#code")).toHaveValue(/^\d{6}$/);
    return page.locator("#code").inputValue();
  });
  expect(filled.codes).toContain(filled.value);
  // The page's own script saw it typed (a React-controlled input would too).
  await expect(page.locator("#seen")).toHaveText(filled.value);
  await page.close();
});

test("«Fill» in the popup types the code into six one-character text boxes, a digit in each", async () => {
  const { site } = running();
  const { page, popup } = await popupOn(site.url("app.northflank.localhost", "/2fa-split"));
  await expect(popup.getByRole("button", { name: "Fill Northflank" })).toBeVisible();
  const boxes = page.locator(".boxes input");
  const filled = await northflankCodes(async () => {
    const closed = popup.waitForEvent("close");
    await popup.getByRole("button", { name: "Fill Northflank" }).click();
    await closed;
    await expect(boxes).toHaveCount(6);
    for (const box of await boxes.all()) await expect(box).toHaveValue(/^\d$/);
    return (await boxes.evaluateAll((els) => els.map((el) => (el as HTMLInputElement).value))).join("");
  });
  expect(filled.codes).toContain(filled.value);
  await page.close();
});

test("the code box opens the menu with the code saved on its own, and a click fills it", async () => {
  const { site, browser } = running();
  const page = await browser.context.newPage();
  await page.goto(site.url("app.northflank.localhost", "/2fa"));
  // The box has the focus: Klav has a code for this page, so its menu opens and waits.
  const menu = await frameOf(page, "/menu.html");
  await expect(menu.getByRole("heading", { name: "One-time code" })).toBeVisible();
  const choice = menu.getByRole("button", { name: /^Northflank/ });
  await expect(choice).toBeVisible();
  await expect(menu.getByText(/No Klav login is for/)).toHaveCount(0);
  await expect(page.locator("#code")).toHaveValue("");
  await waitArmed(page);
  await shoot(page, shots, "menu-codigo-suelto");
  const filled = await northflankCodes(async () => {
    await clickIn(choice);
    await expect(page.locator("#code")).toHaveValue(/^\d{6}$/);
    return page.locator("#code").inputValue();
  });
  expect(filled.codes).toContain(filled.value);
  await expect.poll(() => page.frames().some((f) => f.url().includes("/menu.html"))).toBe(false);
  await page.close();
});

test("the menu of six one-character text boxes fills a digit in each", async () => {
  const { site, browser } = running();
  const page = await browser.context.newPage();
  await page.goto(site.url("app.northflank.localhost", "/2fa-split"));
  const menu = await frameOf(page, "/menu.html");
  const choice = menu.getByRole("button", { name: /^Northflank/ });
  await expect(choice).toBeVisible();
  await waitArmed(page);
  await clickIn(choice);
  const boxes = page.locator(".boxes input");
  for (const box of await boxes.all()) await expect(box).toHaveValue(/^\d$/);
  await page.close();
});

test("a page that puts the site's name before its own domain gets no code, in the popup or in the menu", async () => {
  // northflank.evil.localhost chooses the label «northflank»: only its last
  // two labels (evil.localhost) count, so Northflank's code names nothing here.
  const { site } = running();
  const url = site.url("northflank.evil.localhost", "/2fa");
  const { page, popup } = await popupOn(url);
  await expect(popup.locator("section", { has: popup.getByRole("heading", { name: "Your vault" }) }).locator(".row-title")).toHaveText(["Globex", "Northflank"]);
  await expect(popup.getByRole("heading", { name: /^On / })).toHaveCount(0);
  await expect(popup.getByRole("button", { name: "Fill Northflank" })).toHaveCount(0);
  await popup.close();
  // The focused box opens nothing by itself.
  await page.reload();
  await page.waitForTimeout(1_500);
  expect(page.frames().some((f) => f.url().includes("/menu.html"))).toBe(false);
  // Its glyph opens the menu, which has nothing for this page.
  const menu = await openMenu(page, page.locator("#code"));
  await expect(menu.getByText(/No Klav login is for/)).toBeVisible();
  await expect(menu.locator(".empty strong")).toHaveText("northflank.evil.localhost");
  await expect(menu.getByRole("button", { name: /^Northflank/ })).toHaveCount(0);
  await expect(page.locator("#code")).toHaveValue("");
  await page.close();
});
