import { readFileSync } from 'node:fs';
import { fileURLToPath, URL } from 'node:url';
import { defineConfig } from 'vite';

const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')) as {
  version: string;
};

export default defineConfig({
  esbuild: {
    jsx: 'automatic',
  },
  optimizeDeps: {
    include: ['react/jsx-runtime', 'react/jsx-dev-runtime'],
    esbuildOptions: {
      jsx: 'automatic',
    },
  },
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  resolve: {
    alias: {
      '@icons': fileURLToPath(new URL('../../icons', import.meta.url)),
      '@locales': fileURLToPath(new URL('../../locales', import.meta.url)),
    },
  },
  server: {
    port: 1441,
    strictPort: true,
    fs: { allow: ['..', '../..'] },
  },
  build: {
    target: 'es2022',
    sourcemap: false,
    chunkSizeWarningLimit: 1500,
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
});
