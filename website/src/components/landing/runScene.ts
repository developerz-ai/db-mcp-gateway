// Runs a canvas scene only while there is something to see: on screen, in a
// visible tab, not paused, and never under `prefers-reduced-motion`.

export type Scene = {
  /** The canvas changed size or theme: measure and read colours again. */
  refresh(): void;
  /** Move on by `elapsed` seconds. `now` is the frame's timestamp in ms. */
  advance(elapsed: number, now: number): void;
  /** Paint the current moment. `still` asks for the reduced-motion picture. */
  draw(still: boolean): void;
};

export type SceneRunner = {
  redraw(): void;
  dispose(): void;
};

/** A frame that took longer than this counts as this long, so nothing jumps. */
const LONGEST_STEP_MS = 60;

export function runScene(
  canvas: HTMLCanvasElement,
  watched: Element,
  scene: Scene,
): SceneRunner {
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  // Kept from the event: Chrome drops a `change` that `.matches` was read before.
  let still = reducedMotion.matches;
  let disposed = false;
  let onScreen = false;
  let frame = 0;
  let last = 0;

  const redraw = () => scene.draw(still);
  const refresh = () => {
    // On the way to another page the canvas goes before `dispose` runs.
    if (!canvas.clientWidth) return;
    scene.refresh();
    redraw();
  };
  const tick = (now: number) => {
    const elapsed = last ? Math.min(LONGEST_STEP_MS, now - last) / 1000 : 0;
    last = now;
    frame = requestAnimationFrame(tick);
    scene.advance(elapsed, now);
    redraw();
  };
  const sync = () => {
    const paused = document.documentElement.hasAttribute('data-paused');
    const run = !disposed && !paused && onScreen && !still && !document.hidden;
    if (run && !frame) {
      last = 0;
      frame = requestAnimationFrame(tick);
    } else if (!run && frame) {
      cancelAnimationFrame(frame);
      frame = 0;
    }
  };
  const onMotionPreference = (event: MediaQueryListEvent) => {
    still = event.matches;
    sync();
    redraw();
  };

  const visibility = new IntersectionObserver(
    (entries) => {
      onScreen = entries[entries.length - 1].isIntersecting;
      sync();
    },
    {threshold: 0.12},
  );
  visibility.observe(watched);
  // Also fires once right after observing: that is the first draw.
  const size = new ResizeObserver(refresh);
  size.observe(canvas);
  const theme = new MutationObserver(refresh);
  theme.observe(document.documentElement, {attributeFilter: ['data-theme']});
  // Set by the Pause button (Stage.tsx), which stops every scene at once.
  const pause = new MutationObserver(sync);
  pause.observe(document.documentElement, {attributeFilter: ['data-paused']});
  document.addEventListener('visibilitychange', sync);
  reducedMotion.addEventListener('change', onMotionPreference);

  return {
    redraw,
    dispose() {
      disposed = true;
      sync();
      visibility.disconnect();
      size.disconnect();
      theme.disconnect();
      pause.disconnect();
      document.removeEventListener('visibilitychange', sync);
      reducedMotion.removeEventListener('change', onMotionPreference);
    },
  };
}
