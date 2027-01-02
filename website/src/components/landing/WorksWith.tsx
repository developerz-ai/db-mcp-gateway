import type {ReactNode} from 'react';
import clsx from 'clsx';
import styles from './landing.module.css';

const LISTS = [
  {name: 'Your agent', items: ['Claude Code', 'Cursor', 'VS Code', 'Codex']},
  {name: 'Your login', items: ['Okta', 'Entra ID', 'Keycloak', 'Zitadel']},
  {
    name: 'Your database',
    items: ['PostgreSQL', 'YugabyteDB', 'MongoDB', 'Redis'],
    note: "MySQL and SQL Server don't work yet.",
  },
];

export default function WorksWith(): ReactNode {
  return (
    <section className={clsx(styles.container, styles.worksWithSection)}>
      <h2 className={styles.title}>Fits what you already run.</h2>
      <div className={styles.worksWith}>
        {LISTS.map(({name, items, note}) => (
          <div key={name}>
            <h3 className={styles.listName}>{name}</h3>
            <ul className={styles.list}>
              {items.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
            {note && <p className={styles.listNote}>{note}</p>}
          </div>
        ))}
      </div>
    </section>
  );
}
