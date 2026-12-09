/**
 * The person's own input puts off klavd's idle lock (T31, docs/klavd.md
 * §2, «What counts as use»). The popup and the content scripts report a
 * key, a click, typing or the wheel (`activity` messages, only for events
 * the browser marks `isTrusted`); this sends klavd `activity` for all of
 * them at most once every `activityEvery(idle lock)`, and only while it
 * knows klavd is unlocked. Nothing here runs on a timer: a tab nobody
 * touches, a page that reloads itself or a video that plays sends nothing.
 */
import type { DaemonState } from "./native";
import { REPORT_MS } from "../shared/activity";
import { DaemonError, type DaemonStatus, type Request } from "../shared/protocol";

/** At most one `activity`, and one `status` to learn the state, per minute: the idle lock's default is 15. */
export const ACTIVITY_MS = 60_000;

/**
 * How often to send `activity` for an idle lock of `idleLockSecs`: a third
 * of it, so a short `--idle-lock` doesn't lock a person who keeps typing,
 * between 5 s (how often a page reports, `REPORT_MS`) and a minute. A
 * minute while it isn't known.
 */
export function activityEvery(idleLockSecs: number | undefined): number {
  if (idleLockSecs === undefined || !Number.isFinite(idleLockSecs) || idleLockSecs <= 0) return ACTIVITY_MS;
  return Math.min(ACTIVITY_MS, Math.max(REPORT_MS, Math.floor(idleLockSecs / 3) * 1000));
}

export class ActivityHeartbeat {
  /** What klavd last said: unlocked, locked, or nothing yet. */
  private unlocked: boolean | undefined;
  /** When it said it. */
  private knownAt = -Infinity;
  /** Its idle lock, from the last `status` or `unlock` answer. */
  private idleLockSecs: number | undefined;
  /** When this last asked for `status` itself, answered or not. */
  private askedAt = -Infinity;
  private sentAt = -Infinity;
  private busy = false;

  constructor(
    private readonly call: (request: Request) => Promise<unknown>,
    private readonly now: () => number = () => Date.now(),
  ) {}

  /** What klavd said about itself, to anyone's request (`NativeBridge.onState`). */
  readonly observe = (state: DaemonState): void => {
    if (state.idleLockSecs !== undefined) this.idleLockSecs = state.idleLockSecs;
    this.learn(state.unlocked);
  };

  /** The port closed (klavd or its host went away; a new klavd starts locked): nothing is known until klavd says it again. */
  forget(): void {
    this.unlocked = undefined;
    this.knownAt = -Infinity;
  }

  /** The person pressed a key, clicked, typed or scrolled in the popup or a page. */
  async interaction(): Promise<void> {
    if (this.busy) return;
    const now = this.now();
    const every = activityEvery(this.idleLockSecs);
    if (now - this.sentAt < every) return;
    this.busy = true;
    try {
      if (this.unlocked !== true) {
        // Locked, or not known: ask, at most once every `every` (also when
        // klavd isn't there), and not right after klavd said it's locked.
        if (now - this.askedAt < every || now - this.knownAt < every) return;
        this.askedAt = now;
        const status = (await this.call({ op: "status" })) as Partial<DaemonStatus> | null;
        if (typeof status?.idle_lock_secs === "number") this.idleLockSecs = status.idle_lock_secs;
        const open = status?.unlocked === true;
        this.learn(open);
        if (!open) return;
      }
      this.sentAt = this.now();
      await this.call({ op: "activity" });
    } catch (e) {
      if (e instanceof DaemonError && e.code === "locked") this.learn(false);
    } finally {
      this.busy = false;
    }
  }

  private learn(unlocked: boolean): void {
    this.unlocked = unlocked;
    this.knownAt = this.now();
  }
}
