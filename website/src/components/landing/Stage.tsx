import {type ReactNode, useEffect, useRef, useState} from 'react';
import StillStage from './StillStage';
import {type StagePlayer, createStagePlayer} from './stagePlayer';
import styles from './stage.module.css';

type Question = {ask: string; sql: string; result: ReactNode};

const QUESTIONS: Question[] = [
  {
    ask: 'How many orders this week?',
    sql: 'SELECT count(*) FROM orders\nWHERE created_at > current_date - 7',
    result: (
      <div data-word="answer">
        <p className={styles.answer}>1,284 orders</p>
        <p className={styles.note}>Allowed, and already on record.</p>
      </div>
    ),
  },
  {
    ask: 'Delete order 1042',
    sql: 'DELETE FROM orders WHERE id = 1042',
    result: (
      <div data-word="answer">
        <p className={styles.answer}>Refused</p>
        <p className={styles.note}>
          This login may only read.
          <span className={styles.errorCode}>forbidden_sql</span>
        </p>
      </div>
    ),
  },
  {
    ask: 'Check customer 12345 in production',
    sql: 'SELECT status FROM orders\nWHERE customer_id = 12345',
    result: (
      <>
        <p className={styles.reason} data-word="reason">
          Production asks for a reason first. The agent adds one:{' '}
          <span className={styles.brass}>INC-142</span>
        </p>
        <p className={styles.answer} data-word="answer">
          3 orders found
        </p>
      </>
    ),
  },
];

/**
 * Three sample questions and what the gateway does with each. The markup shows
 * the first one answered; `stagePlayer` takes over once the page has loaded.
 */
export default function Stage(): ReactNode {
  const stage = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const player = useRef<StagePlayer>(null);
  const [current, setCurrent] = useState(0);
  const [playing, setPlaying] = useState(true);

  useEffect(() => {
    if (!stage.current || !canvas.current) return undefined;
    const started = createStagePlayer(
      stage.current,
      canvas.current,
      setCurrent,
    );
    player.current = started;
    return () => started.dispose();
  }, []);

  const ask = (question: number) => {
    setCurrent(question);
    setPlaying(true);
    player.current?.ask(question);
  };
  const toggle = () => {
    setPlaying(!playing);
    player.current?.setPlaying(!playing);
  };

  return (
    <div
      ref={stage}
      className={styles.stage}
      role="group"
      aria-label="Sample questions and what the gateway does with each one">
      <div className={styles.questions}>
        {QUESTIONS.map((question, index) => (
          <button
            key={question.ask}
            type="button"
            className={styles.question}
            aria-pressed={index === current}
            onClick={() => ask(index)}>
            <span className={styles.bullet} aria-hidden="true" />
            {question.ask}
          </button>
        ))}
      </div>
      <div className={styles.queries}>
        {QUESTIONS.map((question, index) => (
          <div
            key={question.ask}
            className={styles.layer}
            data-current={index === current}>
            <div className={styles.sql} data-word="sql">
              {question.sql}
            </div>
          </div>
        ))}
      </div>
      <div className={styles.figure} aria-hidden="true">
        <canvas ref={canvas} className={styles.canvas} />
        <noscript>
          <StillStage />
        </noscript>
        <div className={styles.gatewayLabel}>
          The gateway
          <span className={styles.recorded} data-word="recorded">
            Written down
          </span>
        </div>
        <div className={styles.databaseLabel}>Your database</div>
      </div>
      <div className={styles.results}>
        {QUESTIONS.map((question, index) => (
          <div
            key={question.ask}
            className={styles.layer}
            data-current={index === current}>
            {question.result}
          </div>
        ))}
      </div>
      <button type="button" className={styles.toggle} onClick={toggle}>
        {playing ? 'Pause' : 'Play'}
      </button>
    </div>
  );
}
