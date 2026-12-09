// The field menu's search, pinned above a list long enough to scroll, and a
// later step of a sign-in that names the account (Google's password step:
// the address in a chip and in a hidden account box). The account the page
// names comes first, the search never takes the page's focus, ↑/↓ never
// leave a row behind it, and with nothing here matching it offers all of
// Klav with the same words.
import { resolve } from "node:path";
import { expect, type Frame, type Page, test } from "@playwright/test";
import { type Browser, launch, openMenu, settled, shoot, startStack, type Stack, unlockInBrowser } from "./harness";
import { CHALLENGE_ACCOUNT, type Site, startSite } from "./site";

const shots = process.env.SCREENSHOTS === "1" ? resolve(import.meta.dirname, "..", "..", "..", "docs", "img", "extension") : undefined;
/** More accounts on the site than the menu shows at once; the one the page names would come last on its own. */
const ACCOUNTS = ["ana@example.com", "bea@example.com", "carlos@example.com", "dani@example.com", "eva@example.com", "fer@example.com"];
let stack: Stack;
let site: Site;
let browser: Browser;

test.beforeAll(async () => {
  stack = await startStack();
  site = await startSite();
  for (const [i, username] of [...ACCOUNTS, CHALLENGE_ACCOUNT].entries()) {
    const title = username === CHALLENGE_ACCOUNT ? "Sitio local (trabajo)" : `Sitio local (${username.split("@")[0] ?? ""})`;
    stack.klav(["item", "add", "login", "--title", title, "--username", username, "--url", site.url("/"), "--secret-stdin", "password"], {
      unlocked: true,
      stdin: `MARKER-menu-${String(i)}\n`,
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

/** The menu on the password step, once it stopped growing: capped, its list scrolls inside (`settled` waits for a menu that fits). */
async function challenge(page: Page): Promise<Frame> {
  await page.goto(site.url("/challenge"));
  const menu = await openMenu(page, page.locator("#password"));
  await expect(menu.locator(".scroll .choice")).toHaveCount(ACCOUNTS.length + 1);
  let last = -1;
  await expect
    .poll(
      async () => {
        const height = await menu.evaluate(() => innerHeight);
        const steady = height === last && height > 64;
        last = height;
        return steady;
      },
      { timeout: 10_000, intervals: [100] },
    )
    .toBe(true);
  return menu;
}

test("a step that names the account lists its login first, under a search that leaves the page's focus alone", async () => {
  const page = await browser.context.newPage();
  const menu = await challenge(page);
  await expect(menu.locator(".scroll .choice").first()).toContainText(CHALLENGE_ACCOUNT);
  await expect(menu.locator(".scroll .choice").nth(1)).toContainText(ACCOUNTS[0] ?? "");
  // The list is longer than the menu: it scrolls under the search.
  expect(await menu.evaluate(() => document.body.scrollHeight > innerHeight)).toBe(true);
  await expect(menu.getByLabel("Filter what Klav offers for this field")).toBeVisible();
  // The person can still type the password into the page.
  await expect(page.locator("#password")).toBeFocused();
  await shoot(page, shots, "menu-account-first");
  await page.close();
});

test("↑ and ↓ never leave the focused row under the pinned search", async () => {
  const page = await browser.context.newPage();
  const menu = await challenge(page);
  const where = (): Promise<{ covered: boolean; cut: boolean }> =>
    menu.evaluate(() => {
      const bar = document.querySelector(".pinned")?.getBoundingClientRect();
      const row = document.activeElement?.getBoundingClientRect();
      if (!bar || !row || !document.activeElement?.classList.contains("choice")) throw new Error("no row has the focus");
      return { covered: row.top < bar.bottom - 0.5, cut: row.bottom > innerHeight + 0.5 };
    });
  await menu.locator(".scroll .choice").first().focus();
  // ↑ from the first row goes to the last, at the bottom of the list; then
  // back up one row at a time, the list scrolling under the search.
  for (let i = 0; i <= ACCOUNTS.length; i++) {
    await page.keyboard.press("ArrowUp");
    expect(await where(), `↑ ${String(i + 1)}`).toEqual({ covered: false, cut: false });
  }
  for (let i = 0; i <= ACCOUNTS.length; i++) {
    await page.keyboard.press("ArrowDown");
    expect(await where(), `↓ ${String(i + 1)}`).toEqual({ covered: false, cut: false });
  }
  await page.close();
});

test("the search narrows the list, and with nothing here matching offers all of Klav with the same words", async () => {
  const page = await browser.context.newPage();
  const menu = await challenge(page);
  const search = menu.getByLabel("Filter what Klav offers for this field");
  await search.fill("sirium");
  await expect(menu.locator(".scroll .choice:visible")).toHaveCount(1);
  await expect(menu.locator(".scroll .choice:visible")).toContainText(CHALLENGE_ACCOUNT);
  await search.fill("github");
  await expect(menu.getByText("Nothing matches “github”.")).toBeVisible();
  await expect(menu.getByRole("button", { name: /^Search all of Klav for “github”/ })).toBeVisible();
  await settled(menu);
  await shoot(page, shots, "menu-search-nothing");
  await page.close();
});
