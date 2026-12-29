import {type ReactNode, useEffect, useRef} from 'react';
import clsx from 'clsx';
import {startEndScene} from './endScene';
import {DEVELOPERZ, useRepoUrl} from './links';
import styles from './landing.module.css';

export default function Maintainer(): ReactNode {
  const section = useRef<HTMLElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(
    () =>
      section.current && canvas.current
        ? startEndScene(section.current, canvas.current)
        : undefined,
    [],
  );
  return (
    <section ref={section} className={styles.maintainer}>
      <canvas ref={canvas} aria-hidden="true" className={styles.endCanvas} />
      <div className={clsx(styles.container, styles.maintainerText)}>
        <h2 className={styles.title}>
          Maintained by AI.
          <br />
          In the open.
        </h2>
        <p className={clsx(styles.text, styles.maintainerNote)}>
          developerz.ai looks after this project. It sorts the issues, fixes the
          bugs and reviews the pull requests, and you can read all of it on
          GitHub.
        </p>
        <div className={clsx(styles.actions, styles.maintainerActions)}>
          <a
            className={clsx(styles.button, styles.primary)}
            href={`${useRepoUrl()}/pulls?q=is%3Apr`}>
            See its work
          </a>
          <a className={clsx(styles.button, styles.outline)} href={DEVELOPERZ}>
            Meet developerz.ai
          </a>
        </div>
      </div>
    </section>
  );
}
