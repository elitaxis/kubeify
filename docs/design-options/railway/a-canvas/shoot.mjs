// Usage: node docs/design-options/railway/a-canvas/shoot.mjs [screen]
// Resolves Playwright from this worktree's web/node_modules, falling back to the main checkout's.
import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const local = path.resolve(here, '../../../../web');
const webDir = existsSync(path.join(local, 'node_modules/@playwright/test')) ? local : '/home/chark1es/kubeify/web';
const { chromium } = createRequire(path.join(webDir, 'package.json'))('@playwright/test');

const page = pathToFileURL(path.join(here, 'index.html')).href;
const viewportOnly = new Set(['canvas', 'table', 'service', 'deploy', 'palette']);
const screens = ['projects', 'canvas', 'table', 'service', 'deploy', 'servers', 'palette'];
const only = process.argv[2];

const browser = await chromium.launch();
async function shot(name, theme, width, height, file, fullPage) {
  const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 1, colorScheme: theme, reducedMotion: 'reduce' });
  const p = await ctx.newPage();
  await p.goto(`${page}?shot&theme=${theme}#${name}`, { waitUntil: 'networkidle' });
  await p.evaluate(() => Promise.all(['400 13px Geist', '500 13px Geist', '600 13px Geist', '400 12px "Geist Mono"', '500 12px "Geist Mono"'].map(f => document.fonts.load(f))));
  await p.evaluate(() => document.fonts.ready);
  await p.evaluate(() => window.dispatchEvent(new Event('resize')));
  await p.waitForTimeout(350);
  await p.screenshot({ path: path.join(here, 'shots', file), fullPage, animations: 'disabled' });
  await ctx.close();
}
for (const s of screens) {
  if (only && only !== s) continue;
  for (const t of ['dark', 'light']) await shot(s, t, 1440, 900, `${s}-${t}.png`, !viewportOnly.has(s));
}
if (!only || only === 'mobile') {
  await shot('canvas', 'dark', 390, 844, 'canvas-mobile-dark.png', false);
  await shot('service', 'dark', 390, 844, 'service-mobile-dark.png', false);
}
await browser.close();
console.log('done');
