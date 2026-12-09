import { useId } from 'react';

export interface BrandLogoProps {
  size?: number;
  className?: string;
  decorative?: boolean;
}

/**
 * NodeCheck brand mark (C3): N-topology probe links paired with an emerald
 * dual-wave active beacon over a deep-electric cobalt gradient tile.
 */
export function BrandLogo({ size = 28, className, decorative = true }: BrandLogoProps) {
  const rawId = useId();
  const gradId = `nc-logo-bg-${rawId.replace(/:/g, '')}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      data-brand-logo="nodecheck"
      className={className}
      aria-hidden={decorative ? true : undefined}
      role={decorative ? undefined : 'img'}
      aria-label={decorative ? undefined : 'NodeCheck'}
    >
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="32" y2="32" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#3B82F6" />
          <stop offset="48%" stopColor="#1D4ED8" />
          <stop offset="100%" stopColor="#172554" />
        </linearGradient>
      </defs>
      <rect width="32" height="32" rx="8" fill={`url(#${gradId})`} />
      <path
        d="M 7.4 23.6 L 7.4 11.2 L 21.0 23.6 L 21.0 16.8"
        stroke="#FFFFFF"
        strokeWidth="2.35"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="7.4" cy="23.6" r="2.2" fill="#FFFFFF" />
      <circle cx="7.4" cy="11.2" r="2.2" fill="#FFFFFF" />
      <circle cx="21.0" cy="23.6" r="2.2" fill="#FFFFFF" />
      <circle cx="21.4" cy="9.8" r="1.95" fill="#34D399" />
      <path
        d="M 18.22 11.49 A 3.6 3.6 0 0 1 18.99 7.12"
        stroke="#6EE7B7"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
      <path
        d="M 24.58 8.11 A 3.6 3.6 0 0 1 23.99 12.30"
        stroke="#6EE7B7"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
      <path
        d="M 16.46 12.43 A 5.6 5.6 0 0 1 17.65 5.64"
        stroke="#6EE7B7"
        strokeWidth="1.5"
        strokeLinecap="round"
        opacity="0.75"
      />
      <path
        d="M 26.34 7.17 A 5.6 5.6 0 0 1 25.43 13.69"
        stroke="#6EE7B7"
        strokeWidth="1.5"
        strokeLinecap="round"
        opacity="0.75"
      />
    </svg>
  );
}
