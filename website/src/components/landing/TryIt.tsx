import {type ReactNode, useEffect, useRef, useState} from 'react';
import clsx from 'clsx';
import Link from '@docusaurus/Link';
import {QUICKSTART} from './links';
import styles from './landing.module.css';

// The quickstart's commands (docs/deployment/quickstart.md, "Run it locally").
// On screen the first one is broken in two so that it fits.
const REST = `docker compose up -d --wait
docker compose run --rm ready`;
const SHOWN = `git clone https://github.com/developerz-ai/db-mcp-gateway && \\
  cd db-mcp-gateway/examples/demo
${REST}`;
const COPIED = `git clone https://github.com/developerz-ai/db-mcp-gateway && cd db-mcp-gateway/examples/demo
${REST}`;

const COPIED_FOR_MS = 1800;

function Terminal(): ReactNode {
  const commands = useRef<HTMLPreElement>(null);
  const [copied, setCopied] = useState(0);

  useEffect(() => {
    if (!copied) return undefined;
    const timer = setTimeout(() => setCopied(0), COPIED_FOR_MS);
    return () => clearTimeout(timer);
  }, [copied]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(COPIED);
      setCopied((times) => times + 1);
    } catch {
      // No clipboard here (plain http, or refused): leave the text selected.
      if (commands.current) {
        window.getSelection()?.selectAllChildren(commands.current);
      }
    }
  };

  return (
    <div className={styles.terminal}>
      <div className={styles.terminalBar}>
        Terminal
        <button type="button" className={styles.copy} onClick={copy}>
          {copied ? 'Copied' : 'Copy'}
        </button>
        <span role="status" className={styles.unseen}>
          {copied ? 'Copied' : ''}
        </span>
      </div>
      <pre ref={commands} tabIndex={0} className={styles.commands}>
        {SHOWN}
      </pre>
    </div>
  );
}

export default function TryIt(): ReactNode {
  return (
    <section id="try" className={styles.try}>
      <div className={styles.container}>
        <div className={styles.tryTop}>
          <div>
            <h2 className={styles.tryTitle}>
              Try to
              <br />
              break in.
            </h2>
            <p className={styles.tryNote}>
              You need Docker, Git and Claude Code, and about a minute. The
              database is a small fake shop, so nothing real is at risk.
            </p>
          </div>
          <Terminal />
        </div>
        <div className={styles.prompts}>
          <div className={styles.prompt}>
            <p>Paste the line it prints, then ask Claude</p>
            <p className={styles.promptText}>Show me the 5 latest orders.</p>
          </div>
          <div className={styles.prompt}>
            <p>And after that</p>
            {/* Asked to "delete one", Claude sees it may only read and never
                tries: the gateway has to be the one that refuses. */}
            <p className={styles.promptText}>
              Now send a DELETE for one of them.
            </p>
          </div>
          <Link className={clsx(styles.button, styles.dark)} to={QUICKSTART}>
            Open the quickstart
          </Link>
        </div>
      </div>
    </section>
  );
}
