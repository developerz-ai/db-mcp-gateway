import type {ReactNode} from 'react';

/** The keyhole that stands for the gateway all over the page. */
export default function KeyMark({className}: {className: string}): ReactNode {
  return (
    <svg className={className} viewBox="0 0 16 25" aria-hidden="true">
      <path d="M8 0a7.6 7.6 0 0 1 4.3 13.9L15 25H1l2.7-11.1A7.6 7.6 0 0 1 8 0z" />
    </svg>
  );
}
