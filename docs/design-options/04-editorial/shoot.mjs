// Usage: node shoot.mjs   (from this folder)
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const require = createRequire('/home/chark1es/kubeify/web/package.json');
const { chromium } = require('@playwright/test');

const dir = path.dirname(fileURLToPath(import.meta.url));
const url = pathToFileURL(path.join(dir, 'index.html')).href;
const screens = ['projects', 'project', 'resource', 'log', 'servers', 'signin'];

const browser = await chromium.launch();
async function shot(screen, theme, width, height, file) {
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 1 });
  await page.goto(`${url}?shot&theme=${theme}#${screen}`);
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(250);
  await page.screenshot({ path: path.join(dir, 'shots', file), fullPage: true, animations: 'disabled' });
  await page.close();
}
for (const s of screens) for (const t of ['light', 'dark']) await shot(s, t, 1440, 900, `${s}-${t}.png`);
await shot('project', 'light', 390, 844, 'project-mobile-light.png');
await browser.close();
console.log('done');
