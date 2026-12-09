/**
 * The person's own input in the popup or a page, for klavd's idle lock
 * (T31): the background sends klavd `activity` for it, at most once every
 * third of the idle lock and never more than once a minute for all of them
 * (`background/activity.ts`). Only events the browser marks `isTrusted`
 * count, so a page's own script can't make them, and nothing here runs on
 * a timer.
 */

/** Each page tells the background at most this often: also the shortest gap between two `activity`. */
export const REPORT_MS = 5_000;

/** A listener that calls `report` for a trusted event, at most once every `everyMs`. */
export function inputReporter(report: () => void, everyMs = REPORT_MS, now: () => number = () => Date.now()): (event: Pick<Event, "isTrusted">) => void {
  let last = -Infinity;
  return (event) => {
    if (!event.isTrusted) return;
    const at = now();
    if (at - last < everyMs) return;
    last = at;
    report();
  };
}
