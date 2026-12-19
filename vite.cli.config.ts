import { defineConfig } from 'vite';

export default defineConfig({
  publicDir: false,
  build: {
    ssr: 'src/cli/main.ts',
    outDir: 'cli',
    emptyOutDir: false,
    target: 'node20',
    minify: false,
    rollupOptions: {
      output: {
        entryFileNames: 'pqgate.mjs',
        format: 'es',
        banner: '#!/usr/bin/env node',
      },
    },
  },
});
