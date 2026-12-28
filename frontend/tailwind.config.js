/** @type {import('tailwindcss').Config} */

/** rgb(var(--token) / alpha) so every colour accepts Tailwind opacity modifiers. */
const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;

export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: v('bg-canvas'),
        surface: {
          DEFAULT: v('bg-surface-1'),
          1: v('bg-surface-1'),
          2: v('bg-surface-2'),
          3: v('bg-surface-3'),
        },
        line: { DEFAULT: v('line'), strong: v('line-strong') },
        fg: {
          DEFAULT: v('fg'),
          muted: v('fg-muted'),
          subtle: v('fg-subtle'),
          'on-accent': v('fg-on-accent'),
        },
        crimson: {
          DEFAULT: v('crimson'),
          bright: v('crimson-bright'),
          dim: v('crimson-dim'),
          fg: v('crimson-fg'),
        },
        emerald: {
          DEFAULT: v('emerald'),
          bright: v('emerald-bright'),
          dim: v('emerald-dim'),
          fg: v('emerald-fg'),
        },
        sev: {
          critical: v('sev-critical'),
          high: v('sev-high'),
          medium: v('sev-medium'),
          low: v('sev-low'),
          info: v('sev-info'),
        },
        neutral: {
          50: v('neutral-50'),
          100: v('neutral-100'),
          200: v('neutral-200'),
          300: v('neutral-300'),
          400: v('neutral-400'),
          500: v('neutral-500'),
          600: v('neutral-600'),
          700: v('neutral-700'),
          800: v('neutral-800'),
          900: v('neutral-900'),
          950: v('neutral-950'),
        },

        /* Legacy aliases: used by pages not yet migrated (removed in step 3). */
        card: v('bg-surface-2'),
        elevated: v('bg-surface-3'),
        foreground: v('fg'),
        muted: v('fg-muted'),
        accent: { DEFAULT: v('crimson'), soft: 'rgb(var(--crimson-bright) / 0.14)', light: v('crimson-fg') },
        signal: { DEFAULT: v('emerald-bright'), soft: 'rgb(var(--emerald-bright) / 0.14)' },
        violet: {
          300: v('crimson-fg'),
          400: v('crimson-fg'),
          500: v('crimson-bright'),
          600: v('crimson-bright'),
        },
      },
      fontFamily: {
        sans: ['var(--font-sans)'],
        mono: ['var(--font-mono)'],
      },
      fontSize: {
        label: ['10px', { lineHeight: '1.2', letterSpacing: '0.14em' }],
        '2xs': ['11px', { lineHeight: '1.3' }],
        xs: ['12px', { lineHeight: '1.4' }],
        sm: ['13px', { lineHeight: '1.45' }],
        base: ['14px', { lineHeight: '1.5' }],
        md: ['16px', { lineHeight: '1.5' }],
        lg: ['20px', { lineHeight: '1.3' }],
        xl: ['28px', { lineHeight: '1.15' }],
        '2xl': ['36px', { lineHeight: '1.1' }],
      },
      borderRadius: {
        sm: 'var(--radius-control)',
        DEFAULT: 'var(--radius-control)',
        md: 'var(--radius-card)',
        lg: 'var(--radius-card)',
        xl: 'var(--radius-card)',
        '2xl': 'var(--radius-card)',
        '3xl': 'var(--radius-card)',
      },
      boxShadow: {
        'inner-glow': 'inset 0 1px 0 0 rgb(var(--glow) / 0.06)',
        none: 'none',
      },
      spacing: {
        sidebar: 'var(--sidebar-w)',
        'sidebar-collapsed': 'var(--sidebar-w-collapsed)',
        topbar: 'var(--topbar-h)',
      },
      maxWidth: {
        content: 'var(--content-max)',
      },
      transitionDuration: {
        fast: '150ms',
      },
    },
  },
  plugins: [],
};
