import type {CSSProperties, ReactNode} from 'react';
import clsx from 'clsx';
import {useSeen} from './useSeen';
import styles from './landing.module.css';

type Point = readonly [x: number, y: number];

const range = (length: number) => Array.from({length}, (_, i) => i);

/** Zero-length strokes: with round caps, each one is a dot. */
const dots = (points: Point[]) =>
  points.map(([x, y]) => `M${+x.toFixed(1)} ${+y.toFixed(1)}h0`).join('');

/** 500 dots, one per row the agent may get: 25 across, 20 down. */
const rowDots = (rows: number[]) =>
  dots(rows.flatMap((row) => range(25).map((i): Point => [6 + 12 * i, 6 + 12 * row])));
const ROWS = rowDots(range(19));
const LAST_ROW = rowDots([19]);

/** Ten parts of a ring, one per second: four arcs of dots in each. */
const RING = [
  {radius: 74, count: 6},
  {radius: 86, count: 7},
  {radius: 98, count: 7},
  {radius: 110, count: 7},
];
const SECONDS = range(10).map((second) =>
  dots(
    RING.flatMap(({radius, count}) =>
      range(count).map((i): Point => {
        const degrees = 36 * second + 3 + (30 * (i + 0.5)) / count;
        const angle = (degrees * Math.PI) / 180;
        return [120 + radius * Math.sin(angle), 120 - radius * Math.cos(angle)];
      }),
    ),
  ),
);

const HOOK = `
        o o o o o o
     o o o o o o o o o
  o o o o o o o o o o o o
 o o o o         o o o o o
o o o o             o o o o
 o o o             o o o o
o o o               o o o o
 o o o             o o o o
                  o o o o
                 o o o o o
                o o o o
             o o o o o
            o o o o
           o o o o
            o o o
           o o o
            o o o`;
const POINT = `
          o o o o
           o o o o
          o o o o
           o o o o`;
const drawing = (art: string, firstRow: number) =>
  dots(
    art
      .slice(1)
      .split('\n')
      .flatMap((line, row) =>
        [...line].flatMap((mark, column): Point[] =>
          mark === 'o'
            ? [[11.7 + 5.715 * column, 9.5 + 9.81 * (firstRow + row)]]
            : [],
        ),
      ),
  );
const QUESTION_HOOK = drawing(HOOK, 0);
const QUESTION_POINT = drawing(POINT, 20);

const nth = (n: number) => ({'--n': n}) as CSSProperties;

const LIMITS = [
  {
    title: '500 rows at most',
    setting: 'row_limit: 500',
    picture: (
      <svg viewBox="0 0 300 240" aria-hidden="true" className={styles.rows}>
        <path className={styles.rowsFill} d={ROWS} />
        <path className={clsx(styles.lit, styles.rowsCap)} d={LAST_ROW} />
      </svg>
    ),
  },
  {
    title: '10 seconds at most',
    setting: 'statement_timeout_ms: 10000',
    picture: (
      <svg viewBox="0 0 240 240" aria-hidden="true" className={styles.ring}>
        {SECONDS.map((path, second) => (
          <path
            key={second}
            className={clsx(styles.second, second === 9 && styles.lit)}
            style={nth(second)}
            d={path}
          />
        ))}
      </svg>
    ),
  },
  {
    title: 'A reason every time',
    setting: 'require_reason: true',
    picture: (
      <svg viewBox="0 0 170 240" aria-hidden="true" className={styles.why}>
        <path d={QUESTION_HOOK} />
        <path className={clsx(styles.lit, styles.whyPoint)} d={QUESTION_POINT} />
      </svg>
    ),
  },
];

export default function Limits(): ReactNode {
  return (
    <section className={clsx(styles.container, styles.limitsSection)}>
      <h2 className={styles.title}>You set the limits.</h2>
      <p className={clsx(styles.text, styles.limitsNote)}>
        Access is a short YAML file in your repo. Giving someone more means a
        pull request, so a teammate sees it first. There is an admin API too:
        it is off by default, and logs every change.
      </p>
      <div ref={useSeen()} className={styles.limits}>
        {LIMITS.map(({title, setting, picture}) => (
          <div key={title} className={styles.limit}>
            <div className={styles.picture}>{picture}</div>
            <div>
              <h3 className={styles.limitTitle}>{title}</h3>
              <p className={styles.setting}>{setting}</p>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
