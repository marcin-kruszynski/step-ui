/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './src/pages/**/*.{js,ts,jsx,tsx,mdx}',
    './src/components/**/*.{js,ts,jsx,tsx,mdx}',
    './src/app/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  theme: {
    extend: {
      colors: Object.fromEntries([
        'canvas', 'surface', 'soft', 'line', 'control', 'ink', 'body', 'subtle',
        'brand', 'tint', 'action', 'action-hover',
        'danger', 'danger-soft', 'danger-line', 'success', 'success-soft', 'success-line',
        'success-fill', 'warning', 'warning-soft', 'warning-line',
      ].map(name => [name, `var(--${name})`])),
      borderRadius: {
        lg: "var(--radius)",
        md: "calc(var(--radius) - 2px)",
        sm: "calc(var(--radius) - 4px)",
      },
    },
  },
  plugins: [],
}
