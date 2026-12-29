import type {ReactNode} from 'react';
import clsx from 'clsx';
import styles from './landing.module.css';

const QUESTIONS = [
  {
    question: 'Does the AI still see my data?',
    answer:
      'It sees the rows it asks for, and those go to the AI model you use. The gateway hides the password, not the data. Give its database user only the tables you are fine sharing.',
  },
  {
    question: 'Can it change anything?',
    answer:
      'Not unless you allow it. On PostgreSQL and YugabyteDB you can let a group insert, update or delete, one statement at a time. It can never change the tables themselves.',
  },
  {
    question: 'Is there a hosted version?',
    answer:
      'No. You run it on your own servers, as one container and one small Postgres for its records.',
  },
  {
    question: 'When do I not need it?',
    answer:
      'For a personal or throwaway database, a normal connection string is fine.',
  },
];

export default function Questions(): ReactNode {
  return (
    <section className={clsx(styles.container, styles.questionsSection)}>
      <h2 className={styles.title}>Fair questions</h2>
      <div className={styles.questions}>
        {QUESTIONS.map(({question, answer}, index) => (
          <details key={question} open={index === 0}>
            <summary>
              <span>{question}</span>
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <path d="M8 1.5v13M1.5 8h13" />
              </svg>
            </summary>
            <p>{answer}</p>
          </details>
        ))}
      </div>
    </section>
  );
}
