import { describe, expect, it } from 'vitest';
import { scalePlan } from './WebGlCanvasRenderer';

describe('scalePlan', () => {
  it('draws a fitting picture 1:1', () => {
    expect(scalePlan(2560, 1440, 2560, 1440)).toEqual({ scaleX: 1, scaleY: 1, taps: 1 });
  });

  it('treats a pixel or two of CSS rounding as 1:1 instead of resampling', () => {
    expect(scalePlan(2560, 1440, 2561, 1439)).toEqual({ scaleX: 1, scaleY: 1, taps: 1 });
  });

  it('averages more taps the more the picture is shrunk', () => {
    expect(scalePlan(2560, 1440, 1920, 1080).taps).toBe(2);
    expect(scalePlan(3840, 2160, 1280, 720).taps).toBe(3);
    expect(scalePlan(7680, 4320, 1280, 720).taps).toBe(4);
  });

  it('maps output pixels to source pixels by the shrink factor', () => {
    const plan = scalePlan(3840, 2160, 1920, 1080);
    expect(plan.scaleX).toBe(2);
    expect(plan.scaleY).toBe(2);
  });

  it('enlarges with a single bilinear tap', () => {
    expect(scalePlan(1280, 720, 1920, 1080).taps).toBe(1);
  });
});
