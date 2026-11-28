const { chromium } = require('playwright');
(async () => {
  const sp = process.argv[2];
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1600, height: 1800 }, deviceScaleFactor: 1.5 });
  await p.goto('file://' + sp + '/compose.html'); await p.waitForTimeout(500);
  await p.locator('#hero').screenshot({ path: sp + '/shots/hero.png' });
  await p.locator('#strip').screenshot({ path: sp + '/shots/android.png' });
  await b.close();
})();
