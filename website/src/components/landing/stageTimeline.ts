// What the gateway does with each sample question, second by second.

import {ease} from './dots';

/** How long each question plays before the next one starts. */
export const QUESTION_SECONDS = [7.6, 6.4, 10.6];

/** The moment the reduced-motion picture shows. */
const STILL_AT = 2.95;

const NEVER = Infinity;
/** When the question reaches the gateway and is let through. */
const PASSES_AT = [1.3, NEVER, 4.4];
/** When it reaches the gateway and is stopped: refused, or asked for a reason. */
const STOPPED_AT = [NEVER, 1.3, 1.3];

export type Moment = {
  time: number;
  passesAt: number;
  stoppedAt: number;
  /** When the rows leave the database, and when they leave the gateway. */
  returnsAt: number;
  releasedAt: number;
  /** How far open the keyhole is, 0..1. */
  open: number;
  /** Seconds since the refusal started to spread over the gate; below 0 before. */
  ripple: number;
  /** How strongly the keyhole's rim glows, 0..1. */
  glow: number;
  /** How busy the database is, 0..1. */
  busy: number;
  /** The words: how much of the SQL is typed, and the opacity of the rest. */
  typed: number;
  answer: number;
  reason: number;
  recorded: number;
};

export function momentAt(
  question: number,
  seconds: number,
  still: boolean,
): Moment {
  const time = still ? STILL_AT : seconds;
  const passesAt = PASSES_AT[question];
  const stoppedAt = STOPPED_AT[question];
  const allowed = passesAt !== NEVER;
  const returnsAt = passesAt + 2.1;
  // The audit row is saved first, and only then does the answer go out.
  const savedAt = passesAt + 3.25;
  const releasedAt = savedAt + 0.25;
  const ramp = (start: number, length: number) => ease((time - start) / length);

  const open = still
    ? Number(allowed)
    : ramp(passesAt + 0.15, 0.5) * (1 - ramp(releasedAt + 0.9, 0.5));
  const ripple = time - stoppedAt - 0.85;

  return {
    time,
    passesAt,
    stoppedAt,
    returnsAt,
    releasedAt,
    open,
    ripple,
    glow: Math.max(open, ripple > 0 ? 1 - ripple / 1.4 : 0),
    busy: ramp(passesAt + 1.15, 0.45) * (1 - ramp(returnsAt + 0.5, 0.8)),
    typed: still ? 1 : Math.max(0, Math.min(1, (time - 0.25) / 0.9)),
    answer: still ? 1 : allowed ? ramp(releasedAt + 0.75, 0.35) : ramp(3.1, 0.3),
    reason: still ? 1 : ramp(3, 0.3),
    recorded: still
      ? 1
      : allowed
        ? ramp(savedAt - 0.1, 0.25) * (1 - ramp(releasedAt + 2, 0.5))
        : ramp(2.7, 0.25) * (1 - ramp(5.4, 0.5)),
  };
}
