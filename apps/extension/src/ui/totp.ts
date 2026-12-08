/**
 * Live one-time codes for the popup. A code is asked of klavd only while
 * its row is on screen and the popup is visible; between requests the
 * time blocks count down locally, one per second.
 *
 * With the presence gate on (ADR 0041), a code nobody clicked for never
 * shows a Touch ID dialog or a password question: it is asked `quiet`, and
 * klavd hands it out only inside the browser's open window. Otherwise the
 * row waits for a click (`ask`), and only `reveal` goes through the gate.
 */
import { daemon } from "../shared/messages";
import { DaemonError, type DaemonStatus } from "../shared/protocol";
import { gated } from "./presence";

export interface Code {
  code: string;
  remaining: number;
}

/** A code; `null`: the item has none; `"ask"`: it waits for a click. */
export type Shown = Code | null | "ask";

type Listener = (code: Shown) => void;

/**
 * How a code nobody clicked for is asked: `plain` with the gate off
 * (nothing can ask), `quiet` from a klavd that takes it, and `never` from
 * an older one with the gate on, which would show a dialog.
 */
export type Unasked = "plain" | "quiet" | "never";

export function unasked(status: DaemonStatus): Unasked {
  if (!status.presence) return "plain";
  return status.quiet_supported === true ? "quiet" : "never";
}

interface Watch {
  id: string;
  listeners: Set<Listener>;
  code?: Code;
  fetching?: boolean;
  /** No window covers it: no request until a click or a resume. */
  asking?: boolean;
}

/** Items known to have no code (klavd answered `not_found`). */
const none = new Set<string>();

export class CodeTicker {
  private readonly watches = new Map<string, Watch>();
  private timer: number | undefined;
  /** Until the popup reads `status`, nothing unasked goes. */
  private mode: Unasked = "never";

  constructor() {
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) this.pause();
      else this.resume();
    });
  }

  /** Whether klavd said this item has no code. */
  static hasNone(id: string): boolean {
    return none.has(id);
  }

  /** How codes nobody clicked for are asked, from klavd's `status`. */
  configure(status: DaemonStatus): void {
    this.mode = unasked(status);
  }

  /** Calls `listener` with the item's code now and every second; returns a stop function. */
  watch(id: string, listener: Listener): () => void {
    if (none.has(id)) {
      listener(null);
      return () => undefined;
    }
    let w = this.watches.get(id);
    const fresh = !w;
    if (!w) {
      w = { id, listeners: new Set() };
      this.watches.set(id, w);
    } else if (w.code) {
      listener(w.code);
    } else if (w.asking) {
      listener("ask");
    }
    // Before the first fetch: a row with no window waits at once.
    w.listeners.add(listener);
    if (fresh) void this.fetch(w);
    this.resume();
    const watch = w;
    return () => {
      watch.listeners.delete(listener);
      if (watch.listeners.size === 0) this.watches.delete(id);
      if (this.watches.size === 0) this.pause();
    };
  }

  /** The code on screen for `id`, if any (for copying without another request). */
  current(id: string): Code | undefined {
    return this.watches.get(id)?.code;
  }

  /**
   * A code the person clicked for: through the gate, which may ask for
   * Touch ID or the master password. Its row shows it (`field`: another
   * code field of the item, shown nowhere), and the rows waiting for a
   * click try again quietly: the window it opened may cover them.
   */
  async reveal(id: string, field?: string): Promise<Code> {
    const code = await gated<Code>({ op: "totp", query: id, ...(field !== undefined ? { field } : {}) });
    const w = field === undefined ? this.watches.get(id) : undefined;
    if (w) {
      w.code = code;
      delete w.asking;
      for (const l of w.listeners) l(code);
    }
    for (const other of this.watches.values()) {
      if (other.asking) {
        delete other.asking;
        void this.fetch(other);
      }
    }
    return code;
  }

  stopAll(): void {
    this.watches.clear();
    this.pause();
  }

  private async fetch(w: Watch): Promise<void> {
    if (w.fetching) return;
    if (this.mode === "never") {
      this.wait(w);
      return;
    }
    w.fetching = true;
    try {
      const code = await daemon<Code>({ op: "totp", query: w.id, ...(this.mode === "quiet" ? { quiet: true } : {}) });
      w.code = code;
      delete w.asking;
      for (const l of w.listeners) l(code);
    } catch (e) {
      if (e instanceof DaemonError && (e.code === "presence_required" || e.code === "presence_busy")) {
        this.wait(w);
        return;
      }
      if (e instanceof DaemonError && (e.code === "not_found" || e.code === "invalid")) none.add(w.id);
      delete w.code;
      for (const l of w.listeners) l(null);
      this.watches.delete(w.id);
    } finally {
      w.fetching = false;
    }
  }

  /** No window covers `w`: its row waits for a click. */
  private wait(w: Watch): void {
    delete w.code;
    w.asking = true;
    for (const l of w.listeners) l("ask");
  }

  private resume(): void {
    if (this.timer !== undefined || document.hidden || this.watches.size === 0) return;
    this.timer = window.setInterval(() => {
      this.tick();
    }, 1000);
  }

  private pause(): void {
    window.clearInterval(this.timer);
    this.timer = undefined;
    // Codes on screen are stale after a pause: ask again (quietly) when it resumes.
    for (const w of this.watches.values()) {
      delete w.code;
      delete w.asking;
    }
  }

  private tick(): void {
    for (const w of this.watches.values()) {
      if (w.asking) continue;
      if (!w.code) {
        void this.fetch(w);
        continue;
      }
      w.code = { code: w.code.code, remaining: w.code.remaining - 1 };
      if (w.code.remaining <= 0) void this.fetch(w);
      else for (const l of w.listeners) l(w.code);
    }
  }
}
