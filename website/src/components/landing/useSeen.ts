import {type RefObject, useEffect, useRef} from 'react';

/**
 * Marks an element for its CSS animations: `data-seen` from the first time it
 * is on screen, `data-away` while it is not.
 */
export function useSeen(): RefObject<HTMLDivElement | null> {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const element = ref.current;
    if (!element) return undefined;
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries[entries.length - 1].isIntersecting;
        if (visible) element.dataset.seen = '';
        element.toggleAttribute('data-away', !visible);
      },
      {threshold: 0.12},
    );
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return ref;
}
