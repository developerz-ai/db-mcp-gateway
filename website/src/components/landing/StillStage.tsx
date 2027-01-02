import type {ReactNode} from 'react';
import styles from './stage.module.css';

/**
 * The stage without JavaScript: the same gate and database as `stageScene`
 * draws, as a few pattern fills in the wide geometry's 1328 x 560 units.
 */
export default function StillStage(): ReactNode {
  return (
    <svg className={styles.still} viewBox="0 0 1328 560">
      <defs>
        <pattern
          id="stage-dots"
          width="11"
          height="11"
          patternUnits="userSpaceOnUse">
          <circle cx="5.5" cy="5.5" r="2.4" />
        </pattern>
      </defs>
      <g fill="url(#stage-dots)">
        <path d="M1064 191a104 31 0 0 1 208 0v216a104 31 0 0 1-208 0z" />
        <g transform="matrix(.74 .3 0 1 690 292)">
          <path d="M-190-210h380v420h-380z" />
          <path
            className={styles.stillKey}
            d="M-26 4a46 46 0 1 1 52 0l10 88h-72z"
          />
        </g>
      </g>
    </svg>
  );
}
