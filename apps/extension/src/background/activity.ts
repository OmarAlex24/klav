/**
 * The person's own input puts off klavd's idle lock (T31, docs/klavd.md
 * §2, «What counts as use»). The popup and the content scripts report a
 * key, a click, typing or the wheel (`activity` messages, only for events
 * the browser marks `isTrusted`); this sends klavd `activity` at most once
 * a minute for all of them, and only while it knows klavd is unlocked.
 * Nothing here runs on a timer: a tab nobody touches, a page that reloads
 * itself or a video that plays sends nothing.
 */
import type { AnswerHandler } from "./native";
import { DaemonError, type DaemonStatus, type Request } from "../shared/protocol";

/** At most one `activity`, and one `status` to learn the state, per minute. */
export const ACTIVITY_MS = 60_000;

export class ActivityHeartbeat {
  /** What klavd last said: unlocked, locked, or nothing yet. */
  private unlocked: boolean | undefined;
  /** When it said it. */
  private knownAt = -Infinity;
  /** When this last asked for `status` itself, answered or not. */
  private askedAt = -Infinity;
  private sentAt = -Infinity;
  private busy = false;

  constructor(
    private readonly call: (request: Request) => Promise<unknown>,
    private readonly now: () => number = () => Date.now(),
  ) {}

  /** What klavd answered to anyone's request (`NativeBridge.onAnswer`). */
  readonly observe: AnswerHandler = (op, answer) => {
    if ("error" in answer) {
      if (answer.error.code === "locked") this.learn(false);
      // klavd or its host went away: a new klavd starts locked.
      else if (answer.error.code === "disconnected" || answer.error.code === "host_missing") this.forget();
      return;
    }
    if (op === "status" || op === "unlock") this.learn((answer.ok as Partial<DaemonStatus> | null)?.unlocked === true);
    else if (op === "activity") this.learn(true);
    else if (op === "lock") this.learn(false);
  };

  /** The port closed: nothing is known until klavd says it again. */
  forget(): void {
    this.unlocked = undefined;
    this.knownAt = -Infinity;
  }

  /** The person pressed a key, clicked, typed or scrolled in the popup or a page. */
  async interaction(): Promise<void> {
    if (this.busy) return;
    const now = this.now();
    if (now - this.sentAt < ACTIVITY_MS) return;
    this.busy = true;
    try {
      if (this.unlocked !== true) {
        // Locked, or not known: ask, at most once a minute (also when
        // klavd isn't there), and not right after klavd said it's locked.
        if (now - this.askedAt < ACTIVITY_MS || now - this.knownAt < ACTIVITY_MS) return;
        this.askedAt = now;
        const status = (await this.call({ op: "status" })) as Partial<DaemonStatus> | null;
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
