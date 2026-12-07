// Usage: node docs/design-options/railway/b-command/shoot.mjs [screen]
// Resolves Playwright from the worktree's web/node_modules, falling back to the main checkout's.
import { createRequire } from 'node:module';
import { existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const local = path.resolve(here, '../../../../web');
const webRoot = existsSync(path.join(local, 'node_modules/@playwright/test')) ? local : '/home/chark1es/kubeify/web';
const { chromium } = createRequire(path.join(webRoot, 'package.json'))('@playwright/test');

const page = pathToFileURL(path.join(here, 'index.html')).href;
const outDir = path.join(here, 'shots');
mkdirSync(outDir, { recursive: true });
const only = process.argv[2];

// Viewport shots for the app-like screens, full page for the lists.
const screens = [
  ['projects', true], ['canvas', false], ['table', false], ['service', false],
  ['deploy', false], ['servers', true], ['palette', false],
];

const browser = await chromium.launch();
async function shot(name, theme, width, height, file, fullPage) {
  const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 1, colorScheme: theme });
  const p = await ctx.newPage();
  await p.goto(`${page}?shot&theme=${theme}#${name}`, { waitUntil: 'networkidle' });
  await p.evaluate(() => Promise.all([
    document.fonts.load('400 13px "Geist"'), document.fonts.load('500 13px "Geist"'), document.fonts.load('600 13px "Geist"'),
    document.fonts.load('400 12px "Geist Mono"'), document.fonts.load('500 12px "Geist Mono"'),
  ]));
  await p.evaluate(() => document.fonts.ready);
  await p.evaluate(() => window.dispatchEvent(new Event('resize')));
  await p.waitForTimeout(200);
  await p.screenshot({ path: path.join(outDir, file), fullPage, animations: 'disabled' });
  await ctx.close();
}
for (const [s, full] of screens) {
  if (only && only !== s) continue;
  for (const t of ['dark', 'light']) await shot(s, t, 1440, 900, `${s}-${t}.png`, full);
}
if (!only || only === 'mobile') {
  await shot('canvas', 'dark', 390, 844, 'canvas-mobile-dark.png', false);
  await shot('service', 'dark', 390, 844, 'service-mobile-dark.png', false);
}
await browser.close();
console.log('done');
