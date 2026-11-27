import { resolve } from 'node:path';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  base: '/console/',
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': new URL('./src', import.meta.url).pathname,
      'react-style-singleton': resolve(__dirname, 'src/lib/csp-style-singleton.ts'),
    },
  },
  build: {
    outDir: '../ui/dist',
    emptyOutDir: true,
    cssCodeSplit: false,
    rollupOptions: {
      output: {
        entryFileNames: 'assets/console.js',
        chunkFileNames: 'assets/console-[name].js',
        assetFileNames: (assetInfo) => {
          const isCss = assetInfo.names?.some((n) => n.endsWith('.css'));
          return isCss ? 'assets/console.css' : 'assets/[name][extname]';
        },
      },
    },
  },
});
