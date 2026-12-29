// The keyhole behind the last section: a field of dots with a light over it
// that follows the pointer, or wanders on its own.

import {
  type Palette,
  clamp01,
  dot,
  ease,
  fitCanvas,
  insideKeyhole,
  readLayout,
  readPalette,
} from './dots';
import {runScene} from './runScene';

const GEOMETRY = {
  wide: {pitch: 15, scale: 2.1, centreX: 0.735, centreY: 0.5},
  compact: {pitch: 10, scale: 1.05, centreX: 0.5, centreY: 0.58},
};
const LIGHT = {
  wide: {reach: 420, halo: 340, rim: 4.4, grow: 4},
  compact: {reach: 210, halo: 170, rim: 3, grow: 2.4},
};

type FieldDot = {x: number; y: number; halo: number; fade: number};

/** Starts the scene in `section` and returns its clean-up. */
export function startEndScene(
  section: HTMLElement,
  canvas: HTMLCanvasElement,
): () => void {
  let ctx: CanvasRenderingContext2D | null = null;
  let palette: Palette;
  let light = LIGHT.wide;
  let width = 0;
  let height = 0;
  let centre = {x: 0, y: 0};
  let field: FieldDot[] = [];
  let rim: {x: number; y: number}[] = [];
  let pointer: {x: number; y: number} | null = null;
  let time = 0;

  const runner = runScene(canvas, section, {
    refresh() {
      const layout = readLayout(canvas);
      const {pitch, scale, centreX, centreY} = GEOMETRY[layout];
      light = LIGHT[layout];
      palette = readPalette(canvas);
      width = canvas.clientWidth;
      height = canvas.clientHeight;
      ctx = fitCanvas(canvas, layout, width, height);
      centre = {x: width * centreX, y: height * centreY};
      field = [];
      rim = [];
      for (let y = pitch / 2; y < height; y += pitch) {
        for (let x = pitch / 2; x < width; x += pitch) {
          const u = x - centre.x;
          const v = y - centre.y;
          if (insideKeyhole(u, v, scale, 0)) continue;
          if (insideKeyhole(u, v, scale, pitch * 1.05)) {
            rim.push({x, y});
            continue;
          }
          const fade =
            layout === 'compact'
              ? Math.min(1, y / (height * 0.22)) *
                Math.min(1, (height - y) / (height * 0.1))
              : ease((x - width * 0.46) / (width * 0.24)) *
                ease(y / (height * 0.26)) *
                ease((height - y) / (height * 0.2));
          // Too faint to see even in full light.
          if (fade * 1.1 < 0.03) continue;
          const halo = clamp01(1 - Math.hypot(u, v) / light.halo) * 0.8;
          field.push({x, y, halo, fade});
        }
      }
    },
    advance(_elapsed, now) {
      time = now / 1000;
    },
    draw(still) {
      if (!ctx) return;
      const at = still ? 0 : time;
      const spot = (!still && pointer) || {
        x: centre.x + Math.sin(at * 0.5) * width * 0.3 - width * 0.06,
        y: centre.y + Math.cos(at * 0.38) * height * 0.28 - height * 0.1,
      };
      ctx.clearRect(0, 0, width, height);
      ctx.fillStyle = palette.ink;
      for (const {x, y, halo, fade} of field) {
        const away = Math.hypot(x - spot.x, (y - spot.y) * 1.15) / light.reach;
        const lit = Math.max(1 - away, halo);
        if (fade * (0.1 + lit) < 0.03) continue;
        ctx.globalAlpha = fade * (0.12 + lit * 0.7);
        dot(ctx, x, y, (0.8 + lit * light.grow) * (0.35 + 0.65 * fade));
      }
      ctx.fillStyle = palette.brass;
      ctx.globalAlpha = 1;
      for (const {x, y} of rim) dot(ctx, x, y, light.rim);
    },
  });

  const onMove = (event: PointerEvent) => {
    const box = canvas.getBoundingClientRect();
    pointer = {x: event.clientX - box.left, y: event.clientY - box.top};
  };
  const onLeave = () => {
    pointer = null;
  };
  section.addEventListener('pointermove', onMove);
  section.addEventListener('pointerleave', onLeave);

  return () => {
    runner.dispose();
    section.removeEventListener('pointermove', onMove);
    section.removeEventListener('pointerleave', onLeave);
  };
}
