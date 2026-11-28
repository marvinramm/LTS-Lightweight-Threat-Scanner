const { chromium } = require('playwright');
(async () => {
  const out = process.argv[2];
  const b = await chromium.launch();
  const nav = (p, t) => p.click(`button.nav-item[title="${t}"]`);
  // ── desktop ──
  {
    const p = await b.newPage({ viewport: { width: 1360, height: 860 }, locale: 'en-US', deviceScaleFactor: 2, colorScheme: 'dark' });
    await p.goto('http://localhost:5199/'); await p.waitForTimeout(900);
    await nav(p, 'Vulnerabilities'); await p.click('button:has-text("Start check")'); await p.waitForTimeout(1200);
    await p.screenshot({ path: `${out}/audit.png` });
    await nav(p, 'Overview'); await p.waitForTimeout(300);
    await p.click('button:has-text("Quick scan")'); await p.waitForTimeout(1500);
    await p.screenshot({ path: `${out}/scan.png` });
    await p.waitForTimeout(6000);
    await nav(p, 'Overview'); await p.waitForTimeout(900);
    await p.screenshot({ path: `${out}/overview.png` });
    await nav(p, 'Network'); await p.click('button:has-text("Start check")'); await p.waitForTimeout(6500);
    await p.click('.toolbar .seg button:nth-child(2)'); await p.waitForTimeout(800);
    await p.locator('.node.dev', { hasText: 'ipcam' }).click(); await p.waitForTimeout(300);
    await p.evaluate(() => document.querySelector('.toolbar').scrollIntoView({ block: 'start' }));
    await p.waitForTimeout(300);
    await p.screenshot({ path: `${out}/network-map.png` });
    await p.evaluate(() => document.querySelector('main').scrollTo(0, 0));
    await p.click('.modes button:nth-child(2)'); await p.waitForTimeout(2200);
    await p.screenshot({ path: `${out}/world-map.png` });
    await p.close();
  }
  // ── phone (Android) ──
  {
    const p = await b.newPage({ viewport: { width: 390, height: 844 }, locale: 'en-US', deviceScaleFactor: 3, isMobile: true, hasTouch: true });
    await p.goto('http://localhost:5198/'); await p.waitForTimeout(900);
    await p.click('button:has-text("Check vulnerabilities")'); await p.waitForTimeout(1200);
    await nav(p, 'Overview'); await p.waitForTimeout(800);
    await p.screenshot({ path: `${out}/phone-overview.png` });
    await p.click('button:has-text("Quick scan")'); await p.waitForTimeout(1300);
    await p.screenshot({ path: `${out}/phone-scan.png` });
    await p.waitForTimeout(6000);
    await nav(p, 'Network'); await p.click('button:has-text("Start check")'); await p.waitForTimeout(6500);
    await p.click('.toolbar .seg button:nth-child(2)'); await p.waitForTimeout(800);
    await p.evaluate(() => { const t = document.querySelector('.toolbar'); t.scrollIntoView({ block: 'start' }); document.querySelector('main').scrollBy(0, -14); });
    await p.waitForTimeout(300);
    await p.screenshot({ path: `${out}/phone-network.png` });
    await p.evaluate(() => document.querySelector('main').scrollTo(0, 0));
    await p.click('.modes button:nth-child(2)'); await p.waitForTimeout(600);
    await p.click('button:has-text("Allow")'); await p.waitForTimeout(900);
    await p.screenshot({ path: `${out}/phone-traffic.png` });
    await p.close();
  }
  await b.close();
})();
