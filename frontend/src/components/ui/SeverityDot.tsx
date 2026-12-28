import { cn } from '../../lib/cn';
import { severityMeta, type SeverityShape } from '../../lib/severity';

const PATHS: Record<SeverityShape, JSX.Element> = {
  diamond: <path d="M6 0.8 11.2 6 6 11.2 0.8 6Z" />,
  triangle: <path d="M6 1 11.4 10.8H0.6Z" />,
  square: <rect x="1.5" y="1.5" width="9" height="9" />,
  circle: <circle cx="6" cy="6" r="4.6" />,
  dot: <circle cx="6" cy="6" r="2.6" />,
};

export interface SeverityDotProps {
  severity: string;
  size?: number;
  className?: string;
  /** When true the shape carries its own accessible name; otherwise it is decorative. */
  labelled?: boolean;
}

/** A colour-blind safe severity marker: every level has its own shape as well as colour. */
export function SeverityDot({ severity, size = 10, className, labelled = false }: SeverityDotProps) {
  const meta = severityMeta(severity);
  return (
    <svg
      viewBox="0 0 12 12"
      width={size}
      height={size}
      className={cn('shrink-0 fill-current', meta.textClass, className)}
      role={labelled ? 'img' : undefined}
      aria-label={labelled ? `${meta.label} severity` : undefined}
      aria-hidden={labelled ? undefined : true}
      focusable="false"
    >
      {PATHS[meta.shape]}
    </svg>
  );
}
