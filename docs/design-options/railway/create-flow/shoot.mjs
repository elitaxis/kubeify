// Usage: node docs/design-options/railway/create-flow/shoot.mjs [step]
// Resolves Playwright from this worktree's web/node_modules, falling back to the main checkout's.
import { createRequire } from 'node:module';
import { existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const local = path.resolve(here, '../../../../web');
const webDir = existsSync(path.join(local, 'node_modules/@playwright/test')) ? local : '/home/chark1es/kubeify/web';
const { chromium } = createRequire(path.join(webDir, 'package.json'))('@playwright/test');

const page = pathToFileURL(path.join(here, 'index.html')).href;
// Flow order: file prefix → step (#hash).
const shots = [
  ['01-entry', 'entry'], ['02-picker', 'picker'], ['03-repo-search', 'repos'], ['04-detected-railpack', 'detected'],
  ['05-detected-dockerfile', 'dockerfile'], ['06-deploying', 'deploying'], ['07-database', 'database'], ['08-database-ready', 'database-ready'],
  ['09-compose', 'compose'], ['10-compose-errors', 'compose-errors'], ['11-image', 'image'], ['12-nothing-to-build', 'nothing'],
  ['13-github-connect', 'connect'], ['14-empty-environment', 'empty'], ['15-no-permission', 'denied'], ['16-protected', 'protected'], ['17-resume', 'resume'],
];
const phone = ['02-picker', '04-detected-railpack', '06-deploying'];
const only = process.argv[2];
mkdirSync(path.join(here, 'shots'), { recursive: true });

const browser = await chromium.launch();
const errors = [];
async function shot(step, theme, width, height, file) {
  const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 1, colorScheme: theme, reducedMotion: 'reduce' });
  const p = await ctx.newPage();
  p.on('pageerror', e => errors.push(`${file}: ${e.message}`));
  p.on('console', m => { if (m.type() === 'error') errors.push(`${file}: ${m.text()}`); });
  await p.goto(`${page}?shot&theme=${theme}#${step}`, { waitUntil: 'networkidle' });
  await p.evaluate(() => Promise.all(['400 13px Geist', '500 13px Geist', '600 13px Geist', '600 20px Geist', '400 12px "Geist Mono"', '500 12px "Geist Mono"'].map(f => document.fonts.load(f))));
  await p.evaluate(() => document.fonts.ready);
  await p.evaluate(() => window.dispatchEvent(new Event('resize')));
  await p.waitForTimeout(350);
  await p.screenshot({ path: path.join(here, 'shots', file), animations: 'disabled' });
  await ctx.close();
}
for (const [name, step] of shots) {
  if (only && only !== step && only !== name) continue;
  for (const t of ['dark', 'light']) await shot(step, t, 1440, 900, `${name}-${t}.png`);
  if (phone.includes(name)) await shot(step, 'dark', 390, 844, `${name}-390-dark.png`);
}
await browser.close();
if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
console.log('done');
