// Screenshots for option 06. Run from repo root:
//   node docs/design-options/06-panels/shoot.mjs
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(path.resolve(here, '../../../web/package.json'));
const { chromium } = require('@playwright/test');

const page_url = pathToFileURL(path.join(here, 'index.html')).href;
const screens = ['projects', 'project', 'resource', 'deploy', 'servers', 'signin'];
const browser = await chromium.launch();

async function shoot(screen, theme, width, file) {
  const ctx = await browser.newContext({ viewport: { width, height: 900 }, deviceScaleFactor: 1, colorScheme: theme });
  const p = await ctx.newPage();
  await p.goto(`${page_url}?shot=1#${screen}/${theme}`);
  await p.evaluate(() => document.fonts.ready);
  await p.waitForTimeout(250);
  await p.screenshot({ path: path.join(here, 'shots', file), fullPage: true, animations: 'disabled' });
  await ctx.close();
}

for (const s of screens) for (const t of ['light', 'dark']) await shoot(s, t, 1440, `${s}-${t}.png`);
await shoot('project', 'light', 390, 'project-mobile-light.png');
if (process.argv.includes('--extra')) {
  await shoot('resource', 'light', 390, 'resource-mobile-light.png');
  await shoot('deploy', 'dark', 390, 'deploy-mobile-dark.png');
}
await browser.close();
console.log('done');
