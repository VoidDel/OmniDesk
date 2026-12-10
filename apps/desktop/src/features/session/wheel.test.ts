import { describe, expect, it } from 'vitest';

import { WHEEL_GESTURE_GAP_MS, WHEEL_NOTCH_PX, WheelAxis } from './wheel';

const PIXEL = 0;
const LINE = 1;

function run(axis: WheelAxis, deltas: number[], stepMs = 16, mode = PIXEL): number {
  let t = 1000;
  let total = 0;
  for (const d of deltas) {
    total += axis.push(d, mode, t, 800);
    t += stepMs;
  }
  return total;
}

describe('WheelAxis', () => {
  it('sends one notch per mouse-wheel click', () => {
    expect(run(new WheelAxis(), [100, 100, 100], 40)).toBe(3);
    expect(run(new WheelAxis(), [-100, -100], 40)).toBe(-2);
  });

  it('adds up small touchpad deltas instead of a notch per event', () => {
    // 40 events of 5 px = 200 px of travel: 2 notches, not 40.
    expect(run(new WheelAxis(), Array(40).fill(5))).toBe(2);
  });

  it('scrolls at once on the first event of a gesture', () => {
    const axis = new WheelAxis();
    expect(axis.push(4, PIXEL, 0, 800)).toBe(1);
    // The early notch is paid back from the following travel.
    expect(axis.push(90, PIXEL, 10, 800)).toBe(0);
  });

  it('treats slow single small clicks as separate gestures', () => {
    const axis = new WheelAxis();
    expect(axis.push(10, PIXEL, 0, 800)).toBe(1);
    expect(axis.push(10, PIXEL, WHEEL_GESTURE_GAP_MS + 1, 800)).toBe(1);
  });

  it('starts over when the direction reverses', () => {
    const axis = new WheelAxis();
    axis.push(60, PIXEL, 0, 800);
    expect(axis.push(-5, PIXEL, 10, 800)).toBe(-1);
  });

  it('converts line mode deltas', () => {
    expect(run(new WheelAxis(), [3, 3], 40, LINE)).toBe(2);
  });

  it('caps a single event at ten notches', () => {
    expect(new WheelAxis().push(WHEEL_NOTCH_PX * 50, PIXEL, 0, 800)).toBe(10);
  });
});
