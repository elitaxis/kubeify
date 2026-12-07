// Usage: node docs/design-options/railway/c-workspace/shoot.mjs [screen]
// Resolves Playwright from the worktree's web/node_modules, falling back to the main checkout's.
import { createRequire } from 'node:module';
import { existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const local = path.resolve(here, '../../../../web');
const base = existsSync(path.join(local, 'node_modules/@playwright/test')) ? local : '/home/chark1es/kubeify/web';
const { chromium } = createRequire(path.join(base, 'package.json'))('@playwright/test');

const url = pathToFileURL(path.join(here, 'index.html')).href;
const outDir = path.join(here, 'shots');
mkdirSync(outDir, { recursive: true });
const viewportOnly = new Set(['canvas', 'service', 'deploy', 'palette']);
const screens = ['projects', 'canvas', 'service', 'deploy', 'servers', 'palette'];
const only = process.argv[2];

const browser = await chromium.launch();
async function shot(name, theme, width, height, file) {
  const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 1, colorScheme: theme });
  const p = await ctx.newPage();
  await p.goto(`${url}?shot&theme=${theme}#${name}`, { waitUntil: 'networkidle' });
  await p.evaluate(() => Promise.all([
    document.fonts.load('12px "Geist Mono"'), document.fonts.load('500 12px "Geist Mono"'),
    document.fonts.load('13px "Geist"'), document.fonts.load('500 13px "Geist"'), document.fonts.load('600 13px "Geist"'),
  ]));
  await p.evaluate(() => document.fonts.ready);
  await p.waitForTimeout(300);
  await p.screenshot({ path: path.join(outDir, file), fullPage: width < 600 ? false : !viewportOnly.has(name), animations: 'disabled' });
  await ctx.close();
}
for (const s of screens) {
  if (only && only !== s) continue;
  for (const t of ['dark', 'light']) await shot(s, t, 1440, 900, `${s}-${t}.png`);
}
if (!only || only === 'mobile') {
  await shot('canvas', 'dark', 390, 844, 'canvas-mobile-dark.png');
  await shot('service', 'dark', 390, 844, 'service-mobile-dark.png');
}
await browser.close();
console.log('done');
