// Screenshots for the Graphite option. Run: node docs/design-options/03-graphite/shoot.mjs
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const require = createRequire(path.resolve('/home/chark1es/kubeify/web/package.json'));
const { chromium } = require('@playwright/test');

const here = path.dirname(fileURLToPath(import.meta.url));
const url = pathToFileURL(path.join(here, 'index.html')).href;
const screens = ['projects', 'project', 'resource', 'log', 'servers', 'signin'];

const browser = await chromium.launch();
async function shot(name, screen, theme, width, height) {
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 1 });
  await page.goto(`${url}#screen=${screen}&theme=${theme}&chrome=0`);
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(400);
  // Grow the viewport to the full document so fixed/sticky chrome lands where it would on a tall screen.
  const full = await page.evaluate(() => document.documentElement.scrollHeight);
  if (full > height) { await page.setViewportSize({ width, height: full }); await page.waitForTimeout(150); }
  await page.screenshot({ path: path.join(here, 'shots', `${name}.png`), fullPage: true, animations: 'disabled' });
  await page.close();
}
for (const s of screens) for (const t of ['light', 'dark']) await shot(`${s}-${t}`, s, t, 1440, 900);
await shot('project-mobile-light', 'project', 'light', 390, 844);
if (process.argv.includes('--extra')) {
  await shot('project-mobile-dark', 'project', 'dark', 390, 844);
  await shot('resource-mobile-light', 'resource', 'light', 390, 844);
  await shot('log-mobile-dark', 'log', 'dark', 390, 844);
}
await browser.close();
console.log('done');
