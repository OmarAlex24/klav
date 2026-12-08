/**
 * klavd's idle lock and the person's own input (T31, docs/klavd.md §2):
 * a click in a page puts it off, through the content script, the
 * background, the native host and klavd; the events a page's own script
 * makes don't, and neither does a page nobody touches.
 */
import { expect, test } from "@playwright/test";
import { type Browser, launch, startStack, type Stack, unlockInBrowser } from "./harness";
import { type Site, startSite } from "./site";

let stack: Stack;
let browser: Browser;
let site: Site;

test.beforeAll(async () => {
  stack = await startStack();
  site = await startSite();
  browser = await launch(stack);
  await unlockInBrowser(stack, browser);
});

test.afterAll(async () => {
  await browser.context.close();
  await site.close();
  stack.stop();
});

/** klavd's idle lock and the seconds left before it, as `klav status` says (never use itself). */
function lock(): { idle: number; left: number } {
  const status = JSON.parse(stack.klav(["status", "--json"])) as { klavd?: { idle_lock_secs: number; locks_in_secs?: number } };
  const left = status.klavd?.locks_in_secs;
  if (status.klavd === undefined || left === undefined) throw new Error("klavd is locked");
  return { idle: status.klavd.idle_lock_secs, left };
}

const pause = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

test("a click in a page puts off the idle lock, and a page's own events don't", async () => {
  const page = await browser.context.newPage();
  await page.goto(site.url("/login"));
  // Nothing that counts since the unlock: the clock runs down.
  await pause(3_000);
  // The page's own script, many times over: none of it is trusted.
  await page.evaluate(() => {
    for (let i = 0; i < 50; i++) {
      document.body.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true }));
      document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "a", bubbles: true }));
      document.body.click();
    }
  });
  await pause(1_000);
  const before = lock();
  expect(before.left, "the page's own events put nothing off").toBeLessThanOrEqual(before.idle - 3);

  // The person clicks: one `activity` reaches klavd.
  await page.locator("h1").click();
  await expect.poll(() => lock().left, { timeout: 10_000 }).toBeGreaterThan(before.left);
  await page.close();
});
