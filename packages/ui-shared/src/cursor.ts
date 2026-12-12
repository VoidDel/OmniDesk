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
 * Places the remote cursor picture at the pointer. The picture is in remote screen pixels, so
 * it is scaled as the remote screen is shown: `shownWidth` CSS pixels for `frameWidth` remote
 * pixels. Sized any other way, such as by this screen's pixel ratio or as a CSS cursor, it is
 * right only when the remote screen is shown at 1:1.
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
  const scale = shownWidth / frameWidth;
  return {
    x: pointerX - cursor.hotX * scale,
    y: pointerY - cursor.hotY * scale,
    width: cursor.width * scale,
    height: cursor.height * scale,
    smooth: scale * devicePixelRatio < 1,
  };
}
