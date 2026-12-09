import { ext, installCommand } from "../shared/ext";
import {
  DaemonError,
  type DaemonStatus,
  type ErrorBody,
  HOST_NAME,
  PROTOCOL_VERSION,
  type Request,
  type ResponseEnvelope,
} from "../shared/protocol";

/**
 * An error from the host as the pages see it. `extension_not_allowed` is
 * the host refusing this build (its wrapper does not list it): it is
 * shown like a missing host, with the command to run, which the host's
 * message names.
 */
function hostError(error: ErrorBody): DaemonError {
  return error.code === "extension_not_allowed"
    ? new DaemonError("host_missing", error.message)
    : new DaemonError(error.code, error.message, error.presence);
}

/**
 * The line for `request`. An unlock's `shown` (ADR 0041, own choice 34)
 * and a code's `quiet` (a live code nobody clicked for) belong to the
 * envelope, next to `id`: klavd reads them there.
 */
export function envelope(id: number, request: Request): Record<string, unknown> {
  if (request.op === "unlock" && request.shown !== undefined) {
    const { shown, ...rest } = request;
    return { v: PROTOCOL_VERSION, id, request: rest, shown };
  }
  if (request.op === "totp" && request.quiet !== undefined) {
    const { quiet, ...rest } = request;
    return { v: PROTOCOL_VERSION, id, request: rest, ...(quiet ? { quiet } : {}) };
  }
  return { v: PROTOCOL_VERSION, id, request };
}

/** How long to wait for klavd (Touch ID prompts can take a while). */
const TIMEOUT_MS = 120_000;

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: DaemonError) => void;
  timer: ReturnType<typeof setTimeout>;
}

/** A line from klavd that is not a response: an event (agents layer). */
export type EventHandler = (event: Record<string, unknown>) => void;

/**
 * What klavd said about itself in an answer, for observers (`onState`):
 * whether it is unlocked and its idle lock. Never a value, nor anything
 * else an answer or its request carried.
 */
export interface DaemonState {
  unlocked: boolean;
  idleLockSecs?: number;
}

/**
 * The state an answer to `op` tells: from `status`, `unlock`, `lock` and
 * `activity` only. Every other answer (`view`, `autofill`, `totp`…) tells
 * observers nothing.
 */
export function stateOf(op: Request["op"], ok: unknown): DaemonState | undefined {
  switch (op) {
    case "status":
    case "unlock": {
      const status = (typeof ok === "object" && ok !== null ? ok : {}) as Partial<DaemonStatus>;
      const idle = status.idle_lock_secs;
      return { unlocked: status.unlocked === true, ...(typeof idle === "number" ? { idleLockSecs: idle } : {}) };
    }
    case "activity":
      return { unlocked: true };
    case "lock":
      return { unlocked: false };
    default:
      return undefined;
  }
}

/**
 * One long-lived native messaging port to `klav-native-host`. The port is
 * opened on the first call and again after it closes; while it is open,
 * Chromium keeps the service worker alive.
 */
export class NativeBridge {
  private port: chrome.runtime.Port | undefined;
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();
  private readonly eventHandlers: EventHandler[] = [];
  private readonly disconnectHandlers: ((error: DaemonError) => void)[] = [];
  private readonly stateHandlers: ((state: DaemonState) => void)[] = [];

  onEvent(handler: EventHandler): void {
    this.eventHandlers.push(handler);
  }

  /**
   * Called with what klavd says about itself in an answer to `call`,
   * whoever made it (`stateOf`), and with `unlocked: false` for a `locked`
   * error to any request.
   */
  onState(handler: (state: DaemonState) => void): void {
    this.stateHandlers.push(handler);
  }

  /** Called when the port closes (klavd or the host went away). */
  onDisconnect(handler: (error: DaemonError) => void): void {
    this.disconnectHandlers.push(handler);
  }

  get connected(): boolean {
    return this.port !== undefined;
  }

  /** Opens the port now (to receive events without a request). */
  connect(): chrome.runtime.Port {
    if (this.port) return this.port;
    const port = ext.runtime.connectNative(HOST_NAME);
    // The host's refusal of this build, if it answered with one: the
    // reason this port closes (the browser only says the host exited).
    let refused: DaemonError | undefined;
    port.onMessage.addListener((message: unknown) => {
      refused = this.receive(message) ?? refused;
    });
    port.onDisconnect.addListener(() => {
      // Firefox reports the reason on the port itself.
      const portError = (port as { error?: { message?: string } }).error;
      const why = ext.runtime.lastError?.message ?? portError?.message ?? "";
      // Not installed, or the manifest does not list this extension:
      // Chromium says "forbidden". Listed, but the host's wrapper leaves it
      // out (the development build needs `--dev`): the host said so.
      const missing = /not found|no such native application|forbidden/i.test(why);
      const error =
        refused ??
        (missing
          ? new DaemonError("host_missing", `klav-native-host is not installed for this extension: run \`${installCommand()}\``)
          : new DaemonError("disconnected", "the connection to klavd closed"));
      this.port = undefined;
      for (const [id, p] of this.pending) {
        clearTimeout(p.timer);
        p.reject(error);
        this.pending.delete(id);
      }
      for (const handler of this.disconnectHandlers) handler(error);
    });
    this.port = port;
    return port;
  }

  /** Sends one request to klavd and resolves with its `ok` value. */
  call<T>(request: Request): Promise<T> {
    const port = this.connect();
    const id = this.nextId++;
    const answer = new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new DaemonError("timeout", "klavd did not answer in time"));
      }, TIMEOUT_MS);
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
      try {
        port.postMessage(envelope(id, request));
      } catch {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new DaemonError("disconnected", "the connection to klavd closed"));
      }
    });
    if (this.stateHandlers.length > 0) {
      const { op } = request;
      answer.then(
        (ok) => {
          this.tell(stateOf(op, ok));
        },
        (error: unknown) => {
          if (error instanceof DaemonError && error.code === "locked") this.tell({ unlocked: false });
        },
      );
    }
    return answer;
  }

  private tell(state: DaemonState | undefined): void {
    if (state) for (const handler of this.stateHandlers) handler(state);
  }

  /** Sends a line that expects no answer of its own (event replies). */
  post(message: Record<string, unknown>): void {
    this.connect().postMessage(message);
  }

  /** Handles one message; returns the host's refusal if it is one. */
  private receive(message: unknown): DaemonError | undefined {
    if (typeof message !== "object" || message === null) return undefined;
    const record = message as Record<string, unknown>;
    if ("event" in record && typeof record.event === "object" && record.event !== null) {
      for (const handler of this.eventHandlers) handler(record.event as Record<string, unknown>);
      return undefined;
    }
    const response = message as ResponseEnvelope;
    const error = response.error ? hostError(response.error) : undefined;
    const pending = this.pending.get(response.id);
    if (pending) {
      this.pending.delete(response.id);
      clearTimeout(pending.timer);
      if (error) pending.reject(error);
      else pending.resolve(response.ok);
    }
    return response.error?.code === "extension_not_allowed" ? error : undefined;
  }
}
