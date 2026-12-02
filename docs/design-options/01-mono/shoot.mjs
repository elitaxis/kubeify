// Usage: node docs/design-options/01-mono/shoot.mjs   (resolves Playwright from web/node_modules)
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(path.resolve(here, '../../../web/package.json'));
const { chromium } = require('@playwright/test');

const page = pathToFileURL(path.join(here, 'index.html')).href;
const screens = ['projects', 'project', 'resource', 'deploy', 'servers', 'signin'];
const only = process.argv[2];

const browser = await chromium.launch();
async function shot(name, theme, width, file) {
  const ctx = await browser.newContext({ viewport: { width, height: 900 }, deviceScaleFactor: 1, colorScheme: theme });
  const p = await ctx.newPage();
  await p.goto(`${page}?shot&theme=${theme}#${name}`, { waitUntil: 'networkidle' });
  await p.evaluate(() => Promise.all([document.fonts.load('12px "Geist Mono"'), document.fonts.load('500 12px "Geist Mono"'), document.fonts.load('13px "Geist"'), document.fonts.load('500 13px "Geist"'), document.fonts.load('600 13px "Geist"')]));
  await p.evaluate(() => document.fonts.ready);
  await p.waitForTimeout(250);
  await p.screenshot({ path: path.join(here, 'shots', file), fullPage: true, animations: 'disabled' });
  await ctx.close();
}
for (const s of screens) {
  if (only && only !== s) continue;
  for (const t of ['light', 'dark']) await shot(s, t, 1440, `${s}-${t}.png`);
}
if (!only || only === 'mobile') await shot('project', 'light', 390, 'project-mobile-light.png');
await browser.close();
console.log('done');
