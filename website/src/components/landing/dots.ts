// The maths and the brush both canvases share. No React in here.

export type Palette = {background: string; ink: string; brass: string};

export type Layout = 'wide' | 'compact';

export const clamp01 = (x: number): number => Math.max(0, Math.min(1, x));

/** Smoothstep of a value clamped to 0..1. */
export function ease(x: number): number {
  const c = clamp01(x);
  return c * c * (3 - 2 * c);
}

/** A repeatable 0..1 value per index: the scatter is the same on every visit. */
export function scatter(index: number): number {
  const x = Math.sin(index * 127.1 + 11.7) * 43758.5453;
  return x - Math.floor(x);
}

/** Whether (u, v), measured from the keyhole's middle, is inside it. `grow` widens it. */
export function insideKeyhole(
  u: number,
  v: number,
  scale: number,
  grow: number,
): boolean {
  const radius = 46 * scale + grow;
  const fromHead = v + 34 * scale;
  if (u * u + fromHead * fromHead < radius * radius) return true;
  if (v < -20 * scale || v > 92 * scale + grow) return false;
  return Math.abs(u) < (19 + ((v / scale + 20) / 112) * 17) * scale + grow;
}

export function dot(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  radius: number,
): void {
  ctx.beginPath();
  ctx.arc(x, y, radius, 0, 2 * Math.PI);
  ctx.fill();
}

/** The page's own custom properties, so the canvas follows the theme. */
export function readPalette(canvas: HTMLCanvasElement): Palette {
  const css = getComputedStyle(canvas);
  const read = (name: string) => css.getPropertyValue(name).trim();
  return {
    background: read('--bg'),
    ink: read('--ink'),
    brass: read('--brass'),
  };
}

/** Which geometry fits: the stylesheet decides, so breakpoints live in one place. */
export function readLayout(canvas: HTMLCanvasElement): Layout {
  return getComputedStyle(canvas).getPropertyValue('--layout').trim() ===
    'compact'
    ? 'compact'
    : 'wide';
}

/**
 * Sizes the backing store to what is on screen and sets it up to be drawn on
 * in `width` x `height` units.
 */
export function fitCanvas(
  canvas: HTMLCanvasElement,
  layout: Layout,
  width: number,
  height: number,
): CanvasRenderingContext2D | null {
  // The compact dots are small: draw them larger and let the browser scale down.
  const density =
    Math.min(2, window.devicePixelRatio || 1) * (layout === 'compact' ? 1.4 : 1);
  const scale = Math.round(canvas.clientWidth * density) / width;
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const ctx = canvas.getContext('2d');
  ctx?.setTransform(scale, 0, 0, scale, 0, 0);
  return ctx;
}
