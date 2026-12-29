import type {ReactNode} from 'react';
import clsx from 'clsx';
import Link from '@docusaurus/Link';
import KeyMark from './KeyMark';
import {DEVELOPERZ, QUICKSTART, useRepoUrl} from './links';
import styles from './landing.module.css';

export default function SiteNav(): ReactNode {
  const repo = useRepoUrl();
  return (
    <nav aria-label="Main" className={clsx(styles.container, styles.nav)}>
      <a className={styles.brand} href={repo}>
        <KeyMark className={styles.brandMark} />
        db-mcp-gateway
      </a>
      <div className={styles.navLinks}>
        <Link className={clsx(styles.link, styles.wideOnly)} to={QUICKSTART}>
          Docs
        </Link>
        <a
          className={clsx(styles.link, styles.wideOnly)}
          href={`${repo}/blob/main/SECURITY.md`}>
          Security
        </a>
        <a className={styles.link} href={repo}>
          GitHub
        </a>
        <a className={clsx(styles.link, styles.wideOnly)} href={DEVELOPERZ}>
          By developerz.ai
        </a>
      </div>
    </nav>
  );
}
