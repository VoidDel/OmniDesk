import { describe, expect, it } from 'vitest';

import { remoteCursorBox } from './cursor';

// A Windows host at 100 % sends 32-pixel cursors; at 200 %, 64-pixel ones.
const ibeam100 = { width: 32, height: 32, hotX: 8, hotY: 9 };
const ibeam200 = { width: 64, height: 64, hotX: 19, hotY: 20 };

describe('remoteCursorBox', () => {
  it('is 1:1 with the remote screen when it is shown pixel for pixel', () => {
    // Mac (ratio 2), 1920-wide remote shown 1:1: 960 CSS pixels.
    const box = remoteCursorBox(ibeam100, 100, 50, 960, 1920, 2)!;
    expect(box.width).toBe(16);
    expect(box.x).toBe(96);
    expect(box.y).toBe(45.5);
    expect(box.smooth).toBe(false);
  });

  it('grows with the remote screen in Fit', () => {
    // Mac, 1920-wide remote fitted to a 1440-point window: 0.75 CSS pixel per remote pixel.
    const box = remoteCursorBox(ibeam100, 0, 0, 1440, 1920, 2)!;
    expect(box.width).toBe(24);
    expect(box.height).toBe(24);
    expect(box.x).toBe(-6);
    expect(box.smooth).toBe(false);
  });

  it('shrinks with a high-resolution remote screen, smoothly', () => {
    // 3840-wide remote at 200 % fitted to 1440 points: 0.375 CSS, 0.75 device pixel per pixel.
    const box = remoteCursorBox(ibeam200, 0, 0, 1440, 3840, 2)!;
    expect(box.width).toBe(24);
    expect(box.smooth).toBe(true);
  });

  it('stops shrinking at a standard cursor size, so the I-beam stays visible', () => {
    // Browser at ratio 1, 1920-wide remote at 100 % shown 1152 pixels wide: 0.6.
    const small = remoteCursorBox(ibeam100, 0, 0, 1152, 1920, 1)!;
    expect(small.width).toBe(32);
    expect(small.smooth).toBe(false);
    // Browser at ratio 1, 3840-wide remote at 200 % shown 1728 pixels wide: 0.45.
    const big = remoteCursorBox(ibeam200, 0, 0, 1728, 3840, 1)!;
    expect(big.width).toBe(32);
    expect(big.smooth).toBe(true);
  });

  it('lands on whole device pixels', () => {
    const box = remoteCursorBox(ibeam200, 100.3, 50.8, 3840, 3840, 1)!;
    expect(box.x).toBe(81);
    expect(box.y).toBe(31);
  });

  it('draws nothing without a picture or a frame size', () => {
    expect(remoteCursorBox({ ...ibeam100, width: 0 }, 0, 0, 960, 1920, 2)).toBeNull();
    expect(remoteCursorBox(ibeam100, 0, 0, 960, 0, 2)).toBeNull();
  });
});
