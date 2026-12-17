export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: { extend: {
    colors: { navy: '#1c2556', royal: '#0f6f67', teal: '#168b81', powder: '#dff3fb', peach: '#fff2c2', warm: '#f9b9c9', lemon: '#fdd96b' },
    fontFamily: {
      sans: ['"Plus Jakarta Sans"', 'system-ui', 'sans-serif'],
      mono: ['"IBM Plex Mono"', 'ui-monospace', 'monospace'],
      display: ['"Plus Jakarta Sans"', 'system-ui', 'sans-serif']
    },
    keyframes: { stamp: { '0%': { transform: 'scale(1.18) rotate(-3deg)', opacity: '0' }, '100%': { transform: 'scale(1) rotate(-1deg)', opacity: '1' } } },
    animation: { stamp: 'stamp .28s ease-out both' }
  } },
  plugins: []
};
