/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        'cyber-bg': '#0a0e1a',
        'cyber-green': '#00ff88',
        'cyber-cyan': '#00d4ff',
        'cyber-purple': '#7c3aed',
        'cyber-red': '#ff3366',
        'cyber-card': '#111827',
      },
      fontFamily: {
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', '"Liberation Mono"', '"Courier New"', 'monospace'],
      },
      boxShadow: {
        'neon-green': '0 0 10px #00ff88, 0 0 20px rgba(0, 255, 136, 0.2)',
        'neon-cyan': '0 0 10px #00d4ff, 0 0 20px rgba(0, 212, 255, 0.2)',
        'neon-purple': '0 0 10px #7c3aed, 0 0 20px rgba(124, 58, 237, 0.2)',
        'neon-red': '0 0 10px #ff3366, 0 0 20px rgba(255, 51, 102, 0.2)',
      }
    },
  },
  plugins: [],
}
