import { defineConfig } from 'vite';

export default defineConfig({
  publicDir: false,
  build: {
    ssr: 'src/worker.ts',
    outDir: 'dist-worker',
    emptyOutDir: true,
    target: 'es2022',
    minify: false,
    rollupOptions: {
      output: {
        entryFileNames: 'worker.mjs',
        format: 'es',
      },
    },
  },
});
