// @vitest-environment jsdom
// Live one-time codes with the presence gate on (ADR 0041, decision A as
// amended on 2026-12-08): a code nobody clicked for goes `quiet`, so klavd
// never shows a Touch ID dialog or a password question for it; with no
// window open the row waits for a click, and only the click goes through
// the gate.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DaemonError, type DaemonStatus, type Request } from "../src/shared/protocol";

const daemon = vi.fn<(request: Request) => Promise<unknown>>();
const gated = vi.fn<(request: Request) => Promise<unknown>>();
vi.mock("../src/shared/messages", () => ({ daemon: (r: Request) => daemon(r) }));
vi.mock("../src/ui/presence", () => ({ gated: (r: Request) => gated(r) }));

const { CodeTicker, unasked } = await import("../src/ui/totp");
type Shown = Parameters<Parameters<InstanceType<typeof CodeTicker>["watch"]>[1]>[0];

const base = { logged_in: true, unlocked: true, touch_id: { available: true, enrolled: true } };
const gateOn = { ...base, presence: { key: "parent" }, quiet_supported: true } as unknown as DaemonStatus;
const olderKlavd = { ...base, presence: { key: "parent" } } as unknown as DaemonStatus;
const gateOff = base as unknown as DaemonStatus;

const noWindow = (): Promise<never> =>
  Promise.reject(new DaemonError("presence_required", "no presence window covers this value"));

/** Lets the ticker's pending promises settle. */
const settle = async (): Promise<void> => {
  for (let i = 0; i < 5; i++) await Promise.resolve();
};

beforeEach(() => {
  vi.useFakeTimers();
  daemon.mockReset();
  gated.mockReset();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("which way a code nobody clicked for goes", () => {
  it("is quiet with the gate on, plain with it off, and never from an older klavd", () => {
    expect(unasked(gateOn)).toBe("quiet");
    expect(unasked(gateOff)).toBe("plain");
    expect(unasked(olderKlavd)).toBe("never");
  });
});

describe("CodeTicker", () => {
  it("asks quietly, waits for a click with no window open, and never goes through the gate unasked", async () => {
    daemon.mockImplementation(noWindow);
    const ticker = new CodeTicker();
    ticker.configure(gateOn);
    const seen: Shown[] = [];
    ticker.watch("i-gh", (c) => seen.push(c));
    await settle();
    expect(daemon).toHaveBeenCalledWith({ op: "totp", query: "i-gh", quiet: true });
    expect(seen).toEqual(["ask"]);
    // Seconds go by: the waiting row asks nothing more.
    await vi.advanceTimersByTimeAsync(5_000);
    expect(daemon).toHaveBeenCalledTimes(1);
    expect(gated).not.toHaveBeenCalled();
    ticker.stopAll();
  });

  it("a click goes through the gate, shows the code, and the other waiting rows try again quietly", async () => {
    daemon.mockImplementation(noWindow);
    const ticker = new CodeTicker();
    ticker.configure(gateOn);
    const gh: Shown[] = [];
    const aws: Shown[] = [];
    ticker.watch("i-gh", (c) => gh.push(c));
    ticker.watch("i-aws", (c) => aws.push(c));
    await settle();
    expect(gh).toEqual(["ask"]);
    expect(aws).toEqual(["ask"]);
    // Touch ID opened the browser's window: quiet values pass now.
    gated.mockResolvedValue({ code: "123456", remaining: 20 });
    daemon.mockResolvedValue({ code: "654321", remaining: 20 });
    await expect(ticker.reveal("i-gh")).resolves.toEqual({ code: "123456", remaining: 20 });
    await settle();
    expect(gated).toHaveBeenCalledExactlyOnceWith({ op: "totp", query: "i-gh" });
    expect(gh.at(-1)).toEqual({ code: "123456", remaining: 20 });
    expect(daemon).toHaveBeenLastCalledWith({ op: "totp", query: "i-aws", quiet: true });
    expect(aws.at(-1)).toEqual({ code: "654321", remaining: 20 });
    ticker.stopAll();
  });

  it("goes back to waiting when the window lapses, with no dialog", async () => {
    daemon.mockResolvedValueOnce({ code: "111111", remaining: 2 }).mockImplementation(noWindow);
    const ticker = new CodeTicker();
    ticker.configure(gateOn);
    const seen: Shown[] = [];
    ticker.watch("i-gh", (c) => seen.push(c));
    await settle();
    expect(seen).toEqual([{ code: "111111", remaining: 2 }]);
    await vi.advanceTimersByTimeAsync(2_000);
    expect(daemon).toHaveBeenCalledTimes(2);
    expect(daemon).toHaveBeenLastCalledWith({ op: "totp", query: "i-gh", quiet: true });
    expect(seen.at(-1)).toBe("ask");
    expect(gated).not.toHaveBeenCalled();
    ticker.stopAll();
  });

  it("with an older klavd and the gate on, asks klavd nothing until a click", async () => {
    const ticker = new CodeTicker();
    ticker.configure(olderKlavd);
    const seen: Shown[] = [];
    ticker.watch("i-gh", (c) => seen.push(c));
    await vi.advanceTimersByTimeAsync(3_000);
    expect(daemon).not.toHaveBeenCalled();
    expect(seen).toEqual(["ask"]);
    ticker.stopAll();
  });

  it("before the popup read status, asks nothing", async () => {
    const ticker = new CodeTicker();
    const seen: Shown[] = [];
    ticker.watch("i-gh", (c) => seen.push(c));
    await settle();
    expect(daemon).not.toHaveBeenCalled();
    expect(seen).toEqual(["ask"]);
    ticker.stopAll();
  });

  it("with the gate off, asks as before", async () => {
    daemon.mockResolvedValue({ code: "222222", remaining: 30 });
    const ticker = new CodeTicker();
    ticker.configure(gateOff);
    const seen: Shown[] = [];
    ticker.watch("i-gh", (c) => seen.push(c));
    await settle();
    expect(daemon).toHaveBeenCalledWith({ op: "totp", query: "i-gh" });
    expect(seen).toEqual([{ code: "222222", remaining: 30 }]);
    ticker.stopAll();
  });
});
