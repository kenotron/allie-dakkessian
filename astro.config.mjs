import { defineConfig } from 'astro/config';

const site = process.env.SITE_URL || 'https://kenotron.github.io';
const base = process.env.BASE_PATH || '/allie-dakkessian';

export default defineConfig({
  site,
  base,
  output: 'static',
  trailingSlash: 'ignore',
});
