// klavd's idle lock and the person's own input (T31): the background sends
// `activity` at most once every third of the idle lock (a minute at most),
// only while it knows klavd is unlocked, and only after a page or the
// popup reported a trusted event.
import { describe, expect, it } from "vitest";
import { ACTIVITY_MS, ActivityHeartbeat, activityEvery } from "../src/background/activity";
import { inputReporter, REPORT_MS } from "../src/shared/activity";
import { DaemonError, type Request } from "../src/shared/protocol";

/** A klavd that is unlocked or not, and a clock the test moves. */
function setUp(open: boolean): { heartbeat: ActivityHeartbeat; ops: string[]; klavd: { open: boolean; gone: boolean }; clock: { now: number } } {
  const klavd = { open, gone: false };
  const clock = { now: 1_000_000 };
  const ops: string[] = [];
  const call = (request: Request): Promise<unknown> => {
    ops.push(request.op);
    if (klavd.gone) return Promise.reject(new DaemonError("disconnected", "the connection to klavd closed"));
    if (request.op === "status") return Promise.resolve({ logged_in: true, unlocked: klavd.open });
    if (request.op === "activity") return klavd.open ? Promise.resolve({}) : Promise.reject(new DaemonError("locked", "klavd is locked"));
    return Promise.reject(new Error(`unexpected ${request.op}`));
  };
  return { heartbeat: new ActivityHeartbeat(call, () => clock.now), ops, klavd, clock };
}

describe("the activity heartbeat", () => {
  it("sends nothing without the person's input", () => {
    const { ops, clock } = setUp(true);
    clock.now += 10 * ACTIVITY_MS;
    expect(ops).toEqual([]);
  });

  it("sends at most one activity a minute, however much the person types", async () => {
    const { heartbeat, ops, clock } = setUp(true);
    for (let i = 0; i < 50; i++) {
      await heartbeat.interaction();
      clock.now += 1_000;
    }
    // The first asks for the state; then one `activity` per minute.
    expect(ops).toEqual(["status", "activity"]);
    clock.now += ACTIVITY_MS;
    await heartbeat.interaction();
    await heartbeat.interaction();
    expect(ops).toEqual(["status", "activity", "activity"]);
  });

  it("drops input that comes while a call is still out", async () => {
    const { heartbeat, ops } = setUp(true);
    await Promise.all([heartbeat.interaction(), heartbeat.interaction(), heartbeat.interaction()]);
    expect(ops).toEqual(["status", "activity"]);
  });

  it("sends no activity while klavd is locked, and asks for its state at most once a minute", async () => {
    const { heartbeat, ops, klavd, clock } = setUp(false);
    for (let i = 0; i < 30; i++) {
      await heartbeat.interaction();
      clock.now += 1_000;
    }
    expect(ops).toEqual(["status"]);
    // Unlocked elsewhere (the Mac app, the CLI): it learns it at the next ask.
    klavd.open = true;
    clock.now += ACTIVITY_MS;
    await heartbeat.interaction();
    expect(ops).toEqual(["status", "status", "activity"]);
  });

  it("stops when klavd answers locked, until klavd says it is unlocked", async () => {
    const { heartbeat, ops, klavd, clock } = setUp(true);
    await heartbeat.interaction();
    // The idle lock, sleep or the screen lock locked it meanwhile.
    klavd.open = false;
    clock.now += ACTIVITY_MS;
    await heartbeat.interaction();
    expect(ops).toEqual(["status", "activity", "activity"]);
    clock.now += ACTIVITY_MS / 2;
    await heartbeat.interaction();
    expect(ops).toHaveLength(3);
  });

  it("learns from what klavd tells anyone: an unlock lets it send at once, a lock stops it", async () => {
    const { heartbeat, ops, klavd, clock } = setUp(false);
    heartbeat.observe({ unlocked: false });
    await heartbeat.interaction();
    expect(ops, "klavd just said it is locked").toEqual([]);
    klavd.open = true;
    heartbeat.observe({ unlocked: true, idleLockSecs: 900 });
    await heartbeat.interaction();
    expect(ops).toEqual(["activity"]);
    clock.now += ACTIVITY_MS;
    klavd.open = false;
    heartbeat.observe({ unlocked: false });
    await heartbeat.interaction();
    expect(ops).toEqual(["activity"]);
  });

  it("sends as often as a short idle lock needs, from what klavd said", async () => {
    const { heartbeat, ops, clock } = setUp(true);
    heartbeat.observe({ unlocked: true, idleLockSecs: 30 });
    await heartbeat.interaction();
    clock.now += 9_000;
    await heartbeat.interaction();
    expect(ops).toEqual(["activity"]);
    clock.now += 1_000;
    await heartbeat.interaction();
    expect(ops).toEqual(["activity", "activity"]);
  });

  it("asks a klavd that isn't there at most once a minute", async () => {
    const { heartbeat, ops, klavd, clock } = setUp(true);
    klavd.gone = true;
    for (let i = 0; i < 30; i++) {
      await heartbeat.interaction();
      clock.now += 1_000;
    }
    expect(ops).toEqual(["status"]);
  });
});

describe("how often, for klavd's idle lock", () => {
  it("is a third of it, between a page's reports and a minute, and a minute while not known", () => {
    expect(activityEvery(undefined)).toBe(ACTIVITY_MS);
    expect(activityEvery(0)).toBe(ACTIVITY_MS);
    expect(activityEvery(900)).toBe(60_000);
    expect(activityEvery(180)).toBe(60_000);
    expect(activityEvery(60)).toBe(20_000);
    expect(activityEvery(30)).toBe(10_000);
    expect(activityEvery(10)).toBe(REPORT_MS);
    expect(activityEvery(2)).toBe(REPORT_MS);
  });

  /**
   * A person who types without a break in one page for ten minutes, a key
   * every quarter of a second, against a klavd that locks as `server.rs`
   * does: every 2 s, once `idleSecs` passed since the last use (when it
   * locks, the run stops). Only `activity` is use here: `status` isn't.
   * `told` is the idle lock its `status` gives (none: a client that
   * doesn't know it).
   */
  async function typing(idleSecs: number, told: number | undefined): Promise<{ lockedAfterMs: number | undefined; activities: number }> {
    const clock = { now: 1_000_000 };
    const start = clock.now;
    let lastUse = clock.now;
    let activities = 0;
    const call = (request: Request): Promise<unknown> => {
      if (request.op === "status") return Promise.resolve({ logged_in: true, unlocked: true, ...(told === undefined ? {} : { idle_lock_secs: told }) });
      if (request.op !== "activity") return Promise.reject(new Error(`unexpected ${request.op}`));
      activities++;
      lastUse = clock.now;
      return Promise.resolve({});
    };
    const heartbeat = new ActivityHeartbeat(call, () => clock.now);
    let sent: Promise<void> = Promise.resolve();
    const report = inputReporter(
      () => {
        sent = heartbeat.interaction();
      },
      REPORT_MS,
      () => clock.now,
    );
    for (let at = 0; at < 10 * ACTIVITY_MS; at += 250) {
      report({ isTrusted: true });
      await sent;
      if (at % 2_000 === 0 && clock.now - lastUse >= idleSecs * 1_000) return { lockedAfterMs: clock.now - start, activities };
      clock.now += 250;
    }
    return { lockedAfterMs: undefined, activities };
  }

  it("keeps a 30 s idle lock open while the person types", async () => {
    const { lockedAfterMs, activities } = await typing(30, 30);
    expect(lockedAfterMs).toBeUndefined();
    // One every 10 s, not one per key.
    expect(activities).toBe(60);
  });

  it("keeps a 60 s idle lock open while the person types", async () => {
    const { lockedAfterMs, activities } = await typing(60, 60);
    expect(lockedAfterMs).toBeUndefined();
    expect(activities).toBe(30);
  });

  it("keeps the default 15 minutes open with one a minute", async () => {
    const { lockedAfterMs, activities } = await typing(900, 900);
    expect(lockedAfterMs).toBeUndefined();
    expect(activities).toBe(10);
  });

  it("would lock a 30 s idle lock at one a minute: why it reads the idle lock", async () => {
    const { lockedAfterMs } = await typing(30, undefined);
    expect(lockedAfterMs).toBeDefined();
  });
});

describe("what a page reports", () => {
  it("only trusted events, at most once every few seconds", () => {
    let now = 0;
    let reports = 0;
    const report = inputReporter(
      () => {
        reports++;
      },
      REPORT_MS,
      () => now,
    );
    // What a page's own script makes (`dispatchEvent`, `click()`).
    for (let i = 0; i < 10; i++) report({ isTrusted: false });
    expect(reports).toBe(0);
    for (let i = 0; i < 10; i++) {
      report({ isTrusted: true });
      now += 500;
    }
    expect(reports).toBe(1);
    now += REPORT_MS;
    report({ isTrusted: true });
    expect(reports).toBe(2);
  });
});
