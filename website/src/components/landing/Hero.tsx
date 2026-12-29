import type {ReactNode} from 'react';
import clsx from 'clsx';
import Stage from './Stage';
import {useRepoUrl} from './links';
import styles from './landing.module.css';

export default function Hero(): ReactNode {
  return (
    <div className={styles.container}>
      <header>
        <h1 className={styles.headline}>
          Your agent gets answers.
          <br />
          Never the password.
        </h1>
        <div className={styles.intro}>
          <p className={styles.lead}>
            An open source gateway between AI agents and your database. It keeps
            the password, checks every query and writes it down.
          </p>
          <div className={styles.actions}>
            <a className={clsx(styles.button, styles.primary)} href="#try">
              Try the demo
            </a>
            <a
              className={clsx(styles.button, styles.outline)}
              href={useRepoUrl()}>
              View on GitHub
            </a>
          </div>
        </div>
      </header>
      <Stage />
    </div>
  );
}
