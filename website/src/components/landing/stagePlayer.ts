// Plays the sample questions in turn: the canvas and the words beside it.

import {type Palette, fitCanvas, readLayout, readPalette} from './dots';
import {type SceneRunner, runScene} from './runScene';
import {
  type RestingLayers,
  type StageModel,
  buildStage,
  drawStage,
  paintRestingLayers,
} from './stageScene';
import {QUESTION_SECONDS, momentAt} from './stageTimeline';

export type StagePlayer = Pick<SceneRunner, 'setPlaying' | 'dispose'> & {
  /** Starts this question from its beginning. */
  ask(question: number): void;
};

/** `onNext` runs when a question has ended and the next one starts by itself. */
export function createStagePlayer(
  stage: HTMLElement,
  canvas: HTMLCanvasElement,
  onNext: (question: number) => void,
): StagePlayer {
  let question = 0;
  let seconds = 0;
  let ctx: CanvasRenderingContext2D | null = null;
  let palette: Palette;
  let model: StageModel;
  let layers: RestingLayers;

  // The words the timeline moves carry `data-word`; the rest is plain markup.
  const words = (name: string) => [
    ...stage.querySelectorAll<HTMLElement>(`[data-word="${name}"]`),
  ];
  const sql = words('sql');
  const answers = words('answer');
  const reasons = words('reason');
  const recorded = words('recorded');
  const fade = (elements: HTMLElement[], opacity: number) => {
    for (const element of elements) element.style.opacity = String(opacity);
  };

  const runner = runScene(canvas, stage, {
    refresh() {
      const layout = readLayout(canvas);
      palette = readPalette(canvas);
      model = buildStage(layout);
      const {width, height} = model.geometry;
      ctx = fitCanvas(canvas, layout, width, height);
      if (ctx) layers = paintRestingLayers(ctx, model, palette);
      // From here on the timeline decides what shows (stage.module.css).
      stage.dataset.live = '';
    },
    advance(elapsed) {
      seconds += elapsed;
      if (seconds < QUESTION_SECONDS[question]) return;
      seconds = 0;
      question = (question + 1) % QUESTION_SECONDS.length;
      onNext(question);
    },
    draw(still) {
      if (!ctx) return;
      const moment = momentAt(question, seconds, still);
      drawStage(ctx, model, layers, palette, moment);
      for (const line of sql) {
        line.style.clipPath = `inset(-4px ${100 - 100 * moment.typed}% -4px 0)`;
      }
      fade(answers, moment.answer);
      fade(reasons, moment.reason);
      fade(recorded, moment.recorded);
    },
  });

  return {
    setPlaying: runner.setPlaying,
    dispose: runner.dispose,
    ask(next) {
      question = next;
      seconds = 0;
      runner.setPlaying(true);
      runner.redraw();
    },
  };
}
