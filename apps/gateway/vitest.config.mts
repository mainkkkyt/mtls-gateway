import { defineConfig } from 'vitest/config';

export default defineConfig({
  root: __dirname,
  test: {
    name: 'gateway',
    environment: 'node',
    include: ['src/**/*.spec.ts'],
  },
});
