/**
 * Turns DOM wheel deltas into whole wheel notches for the host.
 *
 * A mouse wheel reports about 100 px per notch, but a touchpad (or a free-spinning / hi-res
 * wheel) reports many small deltas. Sending one notch per event made touchpads scroll several
 * times too fast, so deltas add up until they make a notch. The first event of a gesture always
 * yields one notch so a single slow click, or a wheel reporting small steps, still scrolls.
 */

/** Pixels that make one notch: what Chromium and WebKit report for one mouse-wheel click. */
export const WHEEL_NOTCH_PX = 100;
/** A pause longer than this starts a new gesture. */
export const WHEEL_GESTURE_GAP_MS = 250;
/** Per-event cap, matching the host-side clamp. */
const MAX_NOTCHES = 10;
/** DOM_DELTA_LINE: a notch is usually three lines. */
const LINE_PX = WHEEL_NOTCH_PX / 3;

export class WheelAxis {
  private acc = 0;
  private dir = 0;
  private lastAt = Number.NEGATIVE_INFINITY;

  /**
   * Adds one event's delta and returns the whole notches to send now (signed, DOM orientation:
   * positive is down / right).
   */
  push(delta: number, deltaMode: number, now: number, pageSize: number): number {
    if (!Number.isFinite(delta) || delta === 0) return 0;
    const px =
      deltaMode === 1 ? delta * LINE_PX : deltaMode === 2 ? delta * Math.max(1, pageSize) : delta;
    const dir = Math.sign(px);
    const fresh = now - this.lastAt > WHEEL_GESTURE_GAP_MS || dir !== this.dir;
    this.lastAt = now;
    if (fresh) {
      this.acc = 0;
      this.dir = dir;
    }
    this.acc += px;
    let notches = Math.trunc(this.acc / WHEEL_NOTCH_PX);
    if (notches === 0 && fresh) notches = dir;
    // Keep the remainder, even when the first notch was granted early, so a gesture's total
    // distance is not counted twice.
    this.acc -= notches * WHEEL_NOTCH_PX;
    if (notches === 0) return 0; // not -0
    return Math.max(-MAX_NOTCHES, Math.min(MAX_NOTCHES, notches));
  }
}
