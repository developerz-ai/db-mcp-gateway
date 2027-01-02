import {type ReactNode, useEffect, useRef} from 'react';
import clsx from 'clsx';
import KeyMark from './KeyMark';
import {clamp01} from './dots';
import styles from './landing.module.css';

const WRONG_PLACES = [
  'On your laptop',
  'In a config file',
  'In shell history',
  'In a chat with the AI',
];

/**
 * Crosses each line out as it scrolls up the window: `--crossed` goes from 0
 * to 1. The stylesheet takes it as 1 when it is not set.
 */
function crossOutOnScroll(list: HTMLElement): () => void {
  const lines = [...list.children] as HTMLElement[];
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const update = () => {
    const height = window.innerHeight;
    const progress = lines.map((line) =>
      reducedMotion.matches
        ? 1
        : clamp01(
            (height * 0.86 - line.getBoundingClientRect().top) /
              (Math.min(height, 1000) * 0.3),
          ),
    );
    lines.forEach((line, i) =>
      line.style.setProperty('--crossed', progress[i].toFixed(4)),
    );
  };
  update();
  window.addEventListener('scroll', update, {passive: true});
  window.addEventListener('resize', update);
  reducedMotion.addEventListener('change', update);
  return () => {
    window.removeEventListener('scroll', update);
    window.removeEventListener('resize', update);
    reducedMotion.removeEventListener('change', update);
  };
}

export default function PasswordHomes(): ReactNode {
  const list = useRef<HTMLUListElement>(null);
  useEffect(
    () => (list.current ? crossOutOnScroll(list.current) : undefined),
    [],
  );
  return (
    <section
      aria-labelledby="where"
      className={clsx(styles.container, styles.where)}>
      <h2 id="where" className={styles.whereQuestion}>
        Where does the database password live?
      </h2>
      <ul ref={list} className={styles.places}>
        {WRONG_PLACES.map((place) => (
          <li key={place} className={styles.wrongPlace}>
            <s>{place}</s>
          </li>
        ))}
        <li className={styles.rightPlace}>
          In the gateway
          <KeyMark className={styles.placeMark} />
        </li>
      </ul>
      <p className={styles.whereNote}>
        People sign in with their work account. The agent gets a web address, and
        that is all it needs.
      </p>
    </section>
  );
}
