import { createRequire } from 'module';
const require = createRequire('/home/chark1es/kubeify/web/package.json');
const { chromium } = require('@playwright/test');
import path from 'path'; import fs from 'fs';
const dir = path.dirname(new URL(import.meta.url).pathname);
fs.mkdirSync(path.join(dir,'shots'),{recursive:true});
const url = 'file://' + path.join(dir,'index.html');
const screens = ['projects','project','app','log','servers','signin'];
const b = await chromium.launch();
for (const theme of ['light','dark']) {
  const ctx = await b.newContext({ viewport:{width:1440,height:900}, colorScheme: theme, deviceScaleFactor:1 });
  const p = await ctx.newPage();
  for (const s of screens) {
    await p.goto(`${url}?screen=${s}&theme=${theme}&chrome=0`);
    await p.waitForLoadState('networkidle'); await p.evaluate(()=>document.fonts.ready);
    await p.screenshot({ path: path.join(dir,'shots',`${s}-${theme}.png`), fullPage:true });
  }
  await ctx.close();
}
const ctx = await b.newContext({ viewport:{width:390,height:844}, colorScheme:'light', deviceScaleFactor:2 });
const p = await ctx.newPage();
await p.goto(`${url}?screen=project&theme=light&chrome=0`); await p.waitForLoadState('networkidle');
await p.screenshot({ path: path.join(dir,'shots','project-mobile-light.png'), fullPage:true });
for (const s of (process.env.EXTRA||'').split(',').filter(Boolean)) {
  await p.goto(`${url}?screen=${s}&theme=light&chrome=0`); await p.waitForLoadState('networkidle');
  await p.screenshot({ path: path.join(dir,'shots',`_m-${s}.png`), fullPage:true });
}
await b.close();
