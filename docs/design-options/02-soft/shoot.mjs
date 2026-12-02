// Screenshots for the "Soft workspace" option. Run: node shoot.mjs
import { chromium } from '/home/chark1es/kubeify/web/node_modules/@playwright/test/index.mjs';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
const dir = path.dirname(new URL(import.meta.url).pathname);
const url = pathToFileURL(path.join(dir, 'index.html')).href;
const screens = ['projects', 'project', 'app', 'log', 'servers', 'signin'];
const browser = await chromium.launch();
async function shot(screen, theme, width, height, file) {
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 1 });
  await page.goto(`${url}?shot=1&theme=${theme}#${screen}`);
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(dir, 'shots', file), fullPage: true });
  await page.close();
}
for (const s of screens) for (const t of ['light', 'dark']) await shot(s, t, 1440, 900, `${s}-${t}.png`);
await shot('project', 'light', 390, 844, 'project-mobile-light.png');
if (process.argv[2] === 'all-mobile') for (const s of screens) await shot(s, 'dark', 390, 844, `_m-${s}-dark.png`);
await browser.close();
console.log('ok');
