import type {CSSProperties, ReactNode} from 'react';
import clsx from 'clsx';
import KeyMark from './KeyMark';
import {useSeen} from './useSeen';
import styles from './landing.module.css';

type Receipt = {verdict: string; fields: [name: string, value: string][]};

const RECEIPTS: Receipt[] = [
  {
    verdict: 'Refused',
    fields: [
      ['who', 'service:nightly'],
      ['group', 'svc-nightly'],
      ['where', 'staging/shop'],
      ['why', 'cleanup'],
      // No rows or time: the audit row of a refused query has neither.
      ['sql', 'DELETE FROM orders WHERE id = 1042'],
    ],
  },
  {
    verdict: 'Allowed',
    fields: [
      ['who', 'dana@acme.com'],
      ['group', 'oncall'],
      ['where', 'prod/shop'],
      ['why', 'INC-142'],
      ['sql', 'SELECT status FROM orders WHERE customer_id = 12345'],
      ['rows', '3'],
      ['took', '38 ms'],
    ],
  },
];

/** The outline of a paper torn off along its foot, in teeth 10 px deep. */
function torn(teeth: number): string {
  const foot = Array.from({length: 2 * teeth + 1}, (_, i) => {
    const x = +(100 - (50 * i) / teeth).toFixed(2);
    return `${x}% ${i % 2 ? '100%' : 'calc(100% - 10px)'}`;
  });
  return `polygon(0 0, 100% 0, ${foot.join(', ')})`;
}
// About 20 px a tooth: the stylesheet picks the one for the paper's width.
const TORN = {'--torn-15': torn(15), '--torn-20': torn(20)} as CSSProperties;

export default function Receipts(): ReactNode {
  return (
    <section className={clsx(styles.container, styles.receiptsSection)}>
      <div className={styles.receiptsText}>
        <h2 className={styles.title}>Every query leaves a receipt.</h2>
        <p className={clsx(styles.text, styles.receiptsNote)}>
          Who asked, why, and what happened. If the receipt can&#39;t be saved,
          the agent gets no answer.
        </p>
      </div>
      <div ref={useSeen()} className={styles.receipts} style={TORN}>
        {RECEIPTS.map(({verdict, fields}) => (
          <div key={verdict} className={styles.receipt}>
            <div className={styles.paper}>
              <p className={styles.issuer}>db-mcp-gateway</p>
              <dl className={styles.fields}>
                {fields.map(([name, value]) => (
                  <div key={name} className={styles.field}>
                    <dt>{name}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
              </dl>
              <p className={styles.verdict}>
                {verdict}
                <KeyMark className={styles.verdictMark} />
              </p>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
