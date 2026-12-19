/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: 'var(--bg-canvas)',
        surface: 'var(--bg-surface)',
        card: 'var(--bg-card)',
        elevated: 'var(--bg-elevated)',
        line: 'var(--border-line)',
        foreground: 'var(--text-primary)',
        muted: 'var(--text-muted)',
        accent: {
          DEFAULT: '#7c3aed',
          soft: 'rgba(124, 58, 237, 0.14)',
          light: '#a78bfa',
        },
        signal: {
          DEFAULT: '#10b981',
          soft: 'rgba(16, 185, 129, 0.14)',
        },
      },
      fontFamily: {
        sans: ['Inter', 'Segoe UI', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Cascadia Code', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};
