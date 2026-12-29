import type {ReactNode} from 'react';
import clsx from 'clsx';
import Link from '@docusaurus/Link';
import {useThemeConfig} from '@docusaurus/theme-common';
import KeyMark from './KeyMark';
import {DEVELOPERZ, QUICKSTART, useRepoUrl} from './links';
import styles from './landing.module.css';

export default function SiteFooter(): ReactNode {
  const repo = useRepoUrl();
  return (
    <footer className={styles.footer}>
      <div className={clsx(styles.container, styles.footerRow)}>
        <div className={styles.footerBrand}>
          <KeyMark className={styles.footerMark} />
          db-mcp-gateway
        </div>
        <div className={styles.footerLinks}>
          <Link className={styles.link} to={QUICKSTART}>
            Docs
          </Link>
          <a className={styles.link} href={repo}>
            GitHub
          </a>
          <a className={styles.link} href={`${repo}/blob/main/SECURITY.md`}>
            Report a security issue
          </a>
          <a className={styles.link} href={`${repo}/blob/main/LICENSE`}>
            MIT license
          </a>
          <a className={styles.link} href={DEVELOPERZ}>
            developerz.ai
          </a>
          <a
            className={styles.link}
            href="https://sebyx07.com/projects/db-mcp-gateway">
            More on sebyx07.com
          </a>
        </div>
      </div>
      <p className={clsx(styles.container, styles.legal)}>
        {useThemeConfig().footer?.copyright}
      </p>
    </footer>
  );
}
