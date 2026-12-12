/** Where and how large to draw the remote cursor picture, in CSS pixels of the viewport. */
export interface CursorBox {
  x: number;
  y: number;
  width: number;
  height: number;
  /** Smooth scaling: nearest-pixel scaling drops whole rows and columns when shrinking. */
  smooth: boolean;
}

/**
 * The fewest device pixels a cursor picture shrinks to: a standard cursor at 100 % scaling.
 * Shrunk further with a remote screen shown small, such as a 1920-pixel one in a browser window
 * at 0.6, the 1-pixel stem of the text I-beam blurred into grey and was lost on most backgrounds.
 */
const MIN_CURSOR_DEVICE_PX = 32;

/**
 * Places the remote cursor picture at the pointer. The picture is in remote screen pixels, so
 * it is scaled as the remote screen is shown: `shownWidth` CSS pixels for `frameWidth` remote
 * pixels. Sized any other way, such as by this screen's pixel ratio or as a CSS cursor, it is
 * right only when the remote screen is shown at 1:1. It never shrinks below
 * {@link MIN_CURSOR_DEVICE_PX}, and lands on whole device pixels to stay sharp.
 */
export function remoteCursorBox(
  cursor: { width: number; height: number; hotX: number; hotY: number },
  pointerX: number,
  pointerY: number,
  shownWidth: number,
  frameWidth: number,
  devicePixelRatio: number,
): CursorBox | null {
  if (cursor.width <= 0 || cursor.height <= 0 || frameWidth <= 0 || shownWidth <= 0) return null;
  const dpr = devicePixelRatio > 0 ? devicePixelRatio : 1;
  const minDeviceScale = Math.min(1, MIN_CURSOR_DEVICE_PX / Math.max(cursor.width, cursor.height));
  const scale = Math.max(shownWidth / frameWidth, minDeviceScale / dpr);
  const snap = (v: number) => Math.round(v * dpr) / dpr;
  return {
    x: snap(pointerX - cursor.hotX * scale),
    y: snap(pointerY - cursor.hotY * scale),
    width: cursor.width * scale,
    height: cursor.height * scale,
    smooth: scale * dpr < 1,
  };
}
